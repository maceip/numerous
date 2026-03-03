//! ShareAssigner: the LLSS optimization engine.
//!
//! Ports the core logic of the LLSS-MPC `DelayedResharing` optimizer.
//! Given a standard Bristol circuit, the ShareAssigner decides the optimal
//! sharing level for each wire and inserts upgrade gates at level boundaries.
//!
//! The optimizer uses a cost model to minimize total communication:
//! - Linear gates (XOR/ADD) are free within their native domain
//! - Non-linear gates (AND/MUL) cost 1+ field elements of communication
//! - Upgrade gates cost communication proportional to the sharing structure
//!
//! The key insight from LLSS: delaying the resharing (level upgrade) can
//! reduce total communication by batching transitions.

use crate::circuit::{BristolCircuit, ExtendedCircuit, Gate, GateKind, WireId};
use crate::error::LlssError;
use crate::Level;

/// Cost model for the ShareAssigner optimizer.
///
/// Maps the LLSS cost model types from the C++ implementation:
/// - `Replicated`: 3-party replicated secret sharing (RSS)
/// - `Masked`: 2-party masked sharing
/// - `Shamir3`/`Shamir10`: Shamir secret sharing with 3 or 10 parties
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CostModel {
    /// 3-party replicated secret sharing
    Replicated,
    /// 2-party masked sharing
    Masked,
    /// 3-party Shamir sharing
    Shamir3,
    /// 10-party Shamir sharing
    Shamir10,
    /// Custom cost model with per-operation weights
    Custom {
        /// Cost of an upgrade gate (additive -> boolean)
        upgrade_cost: u64,
        /// Cost of a non-linear gate in boolean domain
        boolean_nonlinear_cost: u64,
        /// Cost of a non-linear gate in additive domain
        additive_nonlinear_cost: u64,
    },
}

impl CostModel {
    /// Get the communication cost for a single non-linear gate.
    fn nonlinear_cost(&self, level: &Level) -> f64 {
        match (self, level) {
            (CostModel::Replicated, Level::Boolean) => 1.0,
            (CostModel::Replicated, Level::Additive) => 3.0,
            (CostModel::Masked, Level::Boolean) => 2.0,
            (CostModel::Masked, Level::Additive) => 2.0,
            (CostModel::Shamir3, Level::Boolean) => 1.0,
            (CostModel::Shamir3, Level::Additive) => 2.0,
            (CostModel::Shamir10, Level::Boolean) => 1.0,
            (CostModel::Shamir10, Level::Additive) => 9.0,
            (CostModel::Custom { boolean_nonlinear_cost, .. }, Level::Boolean) => {
                *boolean_nonlinear_cost as f64
            }
            (CostModel::Custom { additive_nonlinear_cost, .. }, Level::Additive) => {
                *additive_nonlinear_cost as f64
            }
            (_, Level::Blinded) => 1.0, // blinded is transient
        }
    }

    /// Get the communication cost for a level upgrade.
    fn upgrade_cost(&self) -> f64 {
        match self {
            CostModel::Replicated => 2.0,
            CostModel::Masked => 3.0,
            CostModel::Shamir3 => 2.0,
            CostModel::Shamir10 => 9.0,
            CostModel::Custom { upgrade_cost, .. } => *upgrade_cost as f64,
        }
    }
}

/// Sharing level assigned to a wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharingLevel {
    pub wire: WireId,
    pub level: Level,
}

/// The ShareAssigner optimizer.
///
/// This is the "brain" of the LLSS system. It analyzes a circuit and decides:
/// 1. Which sharing level each wire should use
/// 2. Where to insert upgrade gates for level transitions
/// 3. The optimal placement that minimizes total communication cost
///
/// Corresponds to the `DelayedResharing` class in the LLSS-MPC C++ code.
pub struct ShareAssigner {
    cost_model: CostModel,
    /// Maximum iterations for the optimization loop.
    max_iterations: usize,
    /// Generalized term size for partitioning.
    term_size: usize,
}

impl ShareAssigner {
    pub fn new(cost_model: CostModel) -> Self {
        Self {
            cost_model,
            max_iterations: 100,
            term_size: 1,
        }
    }

    pub fn with_iterations(mut self, iterations: usize) -> Self {
        self.max_iterations = iterations;
        self
    }

    pub fn with_term_size(mut self, size: usize) -> Self {
        self.term_size = size;
        self
    }

    /// Optimize a Bristol circuit into an extended circuit with level assignments.
    ///
    /// This implements the LLSS optimization pipeline:
    /// 1. Compute the initial (baseline) assignment (all Boolean)
    /// 2. Partition the circuit into generalized terms
    /// 3. Iteratively try level assignments and keep improvements
    /// 4. Insert upgrade gates at level boundaries
    pub fn optimize(
        &self,
        circuit: &BristolCircuit,
    ) -> Result<ExtendedCircuit, LlssError> {
        let num_wires = circuit.num_wires;
        if num_wires == 0 {
            return Err(LlssError::InvalidCircuit("empty circuit".into()));
        }

        // Step 1: Baseline — all wires in Boolean level
        let mut wire_levels = vec![Level::Boolean; num_wires];
        let mut best_cost = self.evaluate_cost(circuit, &wire_levels);

        // Step 2: Build wire dependency graph for level propagation
        let deps = self.build_dependency_map(circuit);

        // Step 3: Iterative optimization
        // Try assigning each non-linear gate's neighborhood to Additive
        // and check if it reduces total cost.
        for _iter in 0..self.max_iterations {
            let mut improved = false;

            for (_gate_idx, gate) in circuit.gates.iter().enumerate() {
                if !matches!(gate.kind, GateKind::And | GateKind::Mul) {
                    continue;
                }

                // Try switching this gate's output to Additive
                let mut candidate = wire_levels.clone();
                candidate[gate.output] = Level::Additive;

                // Propagate: linear gates following this one inherit the level
                self.propagate_level(&mut candidate, gate.output, Level::Additive, circuit, &deps);

                let candidate_cost = self.evaluate_cost(circuit, &candidate);
                if candidate_cost < best_cost {
                    wire_levels = candidate;
                    best_cost = candidate_cost;
                    improved = true;
                }

                // Also try switching inputs to Additive
                let mut candidate2 = wire_levels.clone();
                for &inp in &gate.inputs {
                    candidate2[inp] = Level::Additive;
                    self.propagate_level(
                        &mut candidate2,
                        inp,
                        Level::Additive,
                        circuit,
                        &deps,
                    );
                }
                let cost2 = self.evaluate_cost(circuit, &candidate2);
                if cost2 < best_cost {
                    wire_levels = candidate2;
                    best_cost = cost2;
                    improved = true;
                }
            }

            if !improved {
                break;
            }
        }

        // Step 4: Insert upgrade gates at level boundaries
        let mut extended = ExtendedCircuit::new(
            circuit.clone(),
            wire_levels.clone(),
            best_cost,
        );

        // Assign levels to base circuit gates
        for gate in extended.base.gates.iter_mut() {
            gate.level = wire_levels[gate.output];
        }

        // Find level boundaries and insert upgrade gates
        for (gate_idx, gate) in circuit.gates.iter().enumerate() {
            let output_level = wire_levels[gate.output];
            for &inp in &gate.inputs {
                let input_level = wire_levels[inp];
                if input_level != output_level && input_level != Level::Blinded {
                    // Need an upgrade gate here
                    extended.upgrade_gates.push((
                        gate_idx,
                        Gate {
                            kind: GateKind::Upgrade {
                                from: input_level,
                                to: output_level,
                            },
                            inputs: vec![inp],
                            output: inp, // in-place upgrade
                            level: output_level,
                        },
                    ));
                }
            }
        }

        Ok(extended)
    }

    /// Evaluate the total communication cost of a level assignment.
    fn evaluate_cost(&self, circuit: &BristolCircuit, wire_levels: &[Level]) -> f64 {
        let mut cost = 0.0;

        for gate in &circuit.gates {
            let output_level = wire_levels[gate.output];

            match gate.kind {
                GateKind::And | GateKind::Mul => {
                    cost += self.cost_model.nonlinear_cost(&output_level);
                }
                GateKind::Xor | GateKind::Add | GateKind::Not | GateKind::MulConst(_) => {
                    // Free in their native domain — no cost
                }
                GateKind::Upgrade { .. } => {
                    cost += self.cost_model.upgrade_cost();
                }
            }

            // Add upgrade costs for input level mismatches
            for &inp in &gate.inputs {
                if wire_levels[inp] != output_level {
                    cost += self.cost_model.upgrade_cost();
                }
            }
        }

        cost
    }

    /// Build a map from wire -> list of gates that consume it.
    fn build_dependency_map(&self, circuit: &BristolCircuit) -> Vec<Vec<usize>> {
        let mut deps = vec![Vec::new(); circuit.num_wires];
        for (gate_idx, gate) in circuit.gates.iter().enumerate() {
            for &inp in &gate.inputs {
                if inp < deps.len() {
                    deps[inp].push(gate_idx);
                }
            }
        }
        deps
    }

    /// Propagate a level assignment through linear gates.
    ///
    /// When we assign a wire to a new level, all downstream linear gates
    /// that solely depend on same-level wires can inherit it (for free).
    fn propagate_level(
        &self,
        wire_levels: &mut [Level],
        start_wire: WireId,
        level: Level,
        circuit: &BristolCircuit,
        deps: &[Vec<usize>],
    ) {
        let mut worklist = vec![start_wire];
        while let Some(wire) = worklist.pop() {
            if wire >= deps.len() {
                continue;
            }
            for &gate_idx in &deps[wire] {
                let gate = &circuit.gates[gate_idx];
                // Only propagate through linear gates
                if !matches!(
                    gate.kind,
                    GateKind::Xor | GateKind::Add | GateKind::Not | GateKind::MulConst(_)
                ) {
                    continue;
                }

                // Check if all inputs are at the target level
                let all_same = gate.inputs.iter().all(|&w| wire_levels[w] == level);
                if all_same && wire_levels[gate.output] != level {
                    wire_levels[gate.output] = level;
                    worklist.push(gate.output);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn simple_circuit() -> BristolCircuit {
        BristolCircuit::parse(
            "\
4 8
1 4
1 2
2 1 0 1 4 XOR
2 1 2 3 5 AND
2 1 4 5 6 XOR
2 1 5 6 7 AND
",
        )
        .unwrap()
    }

    #[test]
    fn optimize_simple_circuit() {
        let circuit = simple_circuit();
        let assigner = ShareAssigner::new(CostModel::Replicated);
        let ext = assigner.optimize(&circuit).unwrap();

        // Should produce a valid extended circuit
        assert!(ext.estimated_cost >= 0.0);
        assert_eq!(ext.wire_levels.len(), 8);
        assert!(ext.total_gate_count() >= 4);
    }

    #[test]
    fn cost_model_replicated() {
        let cm = CostModel::Replicated;
        assert_eq!(cm.nonlinear_cost(&Level::Boolean), 1.0);
        assert_eq!(cm.nonlinear_cost(&Level::Additive), 3.0);
        assert_eq!(cm.upgrade_cost(), 2.0);
    }

    #[test]
    fn cost_model_custom() {
        let cm = CostModel::Custom {
            upgrade_cost: 5,
            boolean_nonlinear_cost: 2,
            additive_nonlinear_cost: 4,
        };
        assert_eq!(cm.nonlinear_cost(&Level::Boolean), 2.0);
        assert_eq!(cm.nonlinear_cost(&Level::Additive), 4.0);
        assert_eq!(cm.upgrade_cost(), 5.0);
    }

    #[test]
    fn evaluate_cost_all_boolean() {
        let circuit = simple_circuit();
        let assigner = ShareAssigner::new(CostModel::Replicated);
        let wire_levels = vec![Level::Boolean; 8];
        let cost = assigner.evaluate_cost(&circuit, &wire_levels);
        // 2 AND gates at cost 1.0 each
        assert_eq!(cost, 2.0);
    }

    #[test]
    fn empty_circuit_errors() {
        let circuit = BristolCircuit {
            num_gates: 0,
            num_wires: 0,
            input_wire_counts: vec![],
            output_wire_counts: vec![],
            gates: vec![],
        };
        let assigner = ShareAssigner::new(CostModel::Replicated);
        assert!(assigner.optimize(&circuit).is_err());
    }
}
