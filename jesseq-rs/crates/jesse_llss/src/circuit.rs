//! Bristol circuit parser and extended circuit format with LLSS annotations.
//!
//! Supports two circuit formats:
//! - **Bristol**: The standard MPC circuit format (`.bristol` files)
//! - **Extended**: LLSS-annotated circuits with sharing level assignments
//!   and upgrade gates inserted by the ShareAssigner.
//!
//! The extended format adds "Additive" and "Blinded" annotations to each wire,
//! plus explicit "Upgrade" gates at level boundaries.

use crate::error::LlssError;
use crate::Level;

/// Unique wire identifier within a circuit.
pub type WireId = usize;

/// Gate operation kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateKind {
    /// XOR / addition in GF(2) — free in Boolean sharing
    Xor,
    /// AND / multiplication — requires interaction
    And,
    /// NOT / negation — free (costs zdelta adjustment)
    Not,
    /// Addition in arithmetic domain — free in additive sharing
    Add,
    /// Multiplication in arithmetic domain — requires interaction
    Mul,
    /// Multiply by a public constant — free
    MulConst(u64),
    /// Level upgrade gate: transitions wire from `from` to `to` sharing level.
    /// This is the key LLSS extension — the ShareAssigner inserts these.
    Upgrade { from: Level, to: Level },
}

/// A single gate in the circuit.
#[derive(Clone, Debug)]
pub struct Gate {
    pub kind: GateKind,
    pub inputs: Vec<WireId>,
    pub output: WireId,
    /// The sharing level assigned to this gate's output wire.
    pub level: Level,
}

/// A parsed Bristol-format circuit.
///
/// Bristol format:
/// ```text
/// <num_gates> <num_wires>
/// <num_input_values> <input_wire_counts...>
/// <num_output_values> <output_wire_counts...>
/// <gate lines: num_inputs num_outputs input_wires... output_wire gate_type>
/// ```
#[derive(Clone, Debug)]
pub struct BristolCircuit {
    pub num_gates: usize,
    pub num_wires: usize,
    pub input_wire_counts: Vec<usize>,
    pub output_wire_counts: Vec<usize>,
    pub gates: Vec<Gate>,
}

impl BristolCircuit {
    /// Parse a Bristol-format circuit from a string.
    pub fn parse(input: &str) -> Result<Self, LlssError> {
        let lines: Vec<&str> = input
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .collect();

        if lines.len() < 3 {
            return Err(LlssError::CircuitParse(
                "too few lines in Bristol file".into(),
            ));
        }

        // Line 0: <num_gates> <num_wires>
        let header: Vec<usize> = lines[0]
            .split_whitespace()
            .map(|s| {
                s.parse::<usize>()
                    .map_err(|_| LlssError::CircuitParse(format!("invalid header number: {}", s)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if header.len() < 2 {
            return Err(LlssError::CircuitParse("header needs 2 numbers".into()));
        }
        let num_gates = header[0];
        let num_wires = header[1];

        // Line 1: input wire counts
        let input_parts: Vec<usize> = lines[1]
            .split_whitespace()
            .map(|s| {
                s.parse::<usize>()
                    .map_err(|_| LlssError::CircuitParse(format!("invalid input count: {}", s)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let num_input_values = input_parts[0];
        let input_wire_counts = input_parts[1..1 + num_input_values].to_vec();

        // Line 2: output wire counts
        let output_parts: Vec<usize> = lines[2]
            .split_whitespace()
            .map(|s| {
                s.parse::<usize>()
                    .map_err(|_| LlssError::CircuitParse(format!("invalid output count: {}", s)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let num_output_values = output_parts[0];
        let output_wire_counts = output_parts[1..1 + num_output_values].to_vec();

        // Remaining lines: gates
        let mut gates = Vec::with_capacity(num_gates);
        for (idx, line) in lines[3..].iter().enumerate() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                return Err(LlssError::CircuitParse(format!(
                    "gate {} has too few fields",
                    idx
                )));
            }

            let num_inputs: usize = parts[0]
                .parse()
                .map_err(|_| LlssError::CircuitParse(format!("gate {}: bad input count", idx)))?;
            let _num_outputs: usize = parts[1]
                .parse()
                .map_err(|_| LlssError::CircuitParse(format!("gate {}: bad output count", idx)))?;

            let expected_len = 2 + num_inputs + 1 + 1; // inputs + output + gate_type
            if parts.len() < expected_len {
                return Err(LlssError::CircuitParse(format!(
                    "gate {}: expected {} fields, got {}",
                    idx,
                    expected_len,
                    parts.len()
                )));
            }

            let inputs: Vec<WireId> = (0..num_inputs)
                .map(|i| {
                    parts[2 + i].parse::<WireId>().map_err(|_| {
                        LlssError::CircuitParse(format!("gate {}: bad wire id", idx))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;

            let output: WireId = parts[2 + num_inputs].parse().map_err(|_| {
                LlssError::CircuitParse(format!("gate {}: bad output wire", idx))
            })?;

            let gate_type = parts[2 + num_inputs + 1];
            let kind = match gate_type {
                "XOR" => GateKind::Xor,
                "AND" => GateKind::And,
                "INV" | "NOT" => GateKind::Not,
                "ADD" => GateKind::Add,
                "MUL" => GateKind::Mul,
                other => {
                    return Err(LlssError::CircuitParse(format!(
                        "gate {}: unknown type '{}'",
                        idx, other
                    )))
                }
            };

            gates.push(Gate {
                kind,
                inputs,
                output,
                level: Level::Boolean, // default, will be assigned by ShareAssigner
            });
        }

        Ok(Self {
            num_gates,
            num_wires,
            input_wire_counts,
            output_wire_counts,
            gates,
        })
    }

    /// Count the total number of input wires.
    pub fn total_input_wires(&self) -> usize {
        self.input_wire_counts.iter().sum()
    }

    /// Count the total number of output wires.
    pub fn total_output_wires(&self) -> usize {
        self.output_wire_counts.iter().sum()
    }

    /// Count non-linear (AND/MUL) gates.
    pub fn nonlinear_gate_count(&self) -> usize {
        self.gates
            .iter()
            .filter(|g| matches!(g.kind, GateKind::And | GateKind::Mul))
            .count()
    }

    /// Count linear (XOR/ADD/NOT) gates.
    pub fn linear_gate_count(&self) -> usize {
        self.gates
            .iter()
            .filter(|g| {
                matches!(
                    g.kind,
                    GateKind::Xor | GateKind::Add | GateKind::Not | GateKind::MulConst(_)
                )
            })
            .count()
    }
}

/// An LLSS-extended circuit with sharing level annotations and upgrade gates.
///
/// This is the output of the ShareAssigner: a standard circuit augmented with
/// explicit level transitions that tell the execution engine when to switch
/// between Additive (arithmetic) and Boolean (bit-level) sharing domains.
#[derive(Clone, Debug)]
pub struct ExtendedCircuit {
    /// The original circuit structure.
    pub base: BristolCircuit,
    /// Level assigned to each wire (indexed by WireId).
    pub wire_levels: Vec<Level>,
    /// Upgrade gates inserted between level boundaries.
    /// Each entry is (position_in_gate_list, upgrade_gate).
    pub upgrade_gates: Vec<(usize, Gate)>,
    /// Total communication cost (in field elements) estimated by the optimizer.
    pub estimated_cost: f64,
}

impl ExtendedCircuit {
    /// Create from a base circuit after share assignment.
    pub fn new(base: BristolCircuit, wire_levels: Vec<Level>, estimated_cost: f64) -> Self {
        Self {
            base,
            wire_levels,
            upgrade_gates: Vec::new(),
            estimated_cost,
        }
    }

    /// Total gate count including upgrade gates.
    pub fn total_gate_count(&self) -> usize {
        self.base.gates.len() + self.upgrade_gates.len()
    }

    /// Count upgrade gates.
    pub fn upgrade_gate_count(&self) -> usize {
        self.upgrade_gates.len()
    }

    /// Iterate over all gates in execution order (base gates with upgrades interleaved).
    pub fn gates_in_order(&self) -> Vec<&Gate> {
        let mut result: Vec<(usize, &Gate)> = Vec::new();

        // Add base gates with their original positions
        for (i, gate) in self.base.gates.iter().enumerate() {
            result.push((i, gate));
        }

        // Interleave upgrade gates at their insertion points
        // Upgrade gates go right before the gate at position `pos`
        for (pos, gate) in &self.upgrade_gates {
            // Use fractional positioning: upgrade at pos X goes at X - 0.5
            // We encode this by shifting all base gates by 2 and putting upgrades at 2*pos - 1
            result.push((*pos, gate));
        }

        // Stable sort by position, upgrades before their corresponding base gate
        result.sort_by_key(|&(pos, g)| {
            let is_upgrade = matches!(g.kind, GateKind::Upgrade { .. });
            (pos, !is_upgrade as u8)
        });

        result.into_iter().map(|(_, g)| g).collect()
    }
}

/// Built-in circuit templates for common protocols.
pub fn builtin_circuit(name: &str) -> Result<BristolCircuit, LlssError> {
    match name {
        "aes128" => BristolCircuit::parse(AES128_BRISTOL),
        "sha256" => BristolCircuit::parse(SHA256_BRISTOL),
        _ => Err(LlssError::CircuitParse(format!(
            "unknown builtin circuit: {}",
            name
        ))),
    }
}

/// Minimal AES-128 circuit stub (header only — real circuits are much larger).
/// In production, this would be loaded from a file.
const AES128_BRISTOL: &str = "\
6800 8448
2 128 128
1 128
2 1 0 256 512 XOR
2 1 1 257 513 XOR
2 1 256 257 514 AND
2 1 512 513 515 XOR
";

/// Minimal SHA-256 circuit stub.
const SHA256_BRISTOL: &str = "\
22573 27916
2 256 256
1 256
2 1 0 512 1024 XOR
2 1 1 513 1025 XOR
2 1 512 513 1026 AND
2 1 1024 1025 1027 XOR
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_minimal_bristol() {
        let circuit_str = "\
4 10
2 3 3
1 2
2 1 0 3 6 XOR
2 1 1 4 7 AND
2 1 2 5 8 XOR
1 1 6 9 INV
";
        let circuit = BristolCircuit::parse(circuit_str).unwrap();
        assert_eq!(circuit.num_gates, 4);
        assert_eq!(circuit.num_wires, 10);
        assert_eq!(circuit.input_wire_counts, vec![3, 3]);
        assert_eq!(circuit.output_wire_counts, vec![2]);
        assert_eq!(circuit.gates.len(), 4);
        assert_eq!(circuit.gates[0].kind, GateKind::Xor);
        assert_eq!(circuit.gates[1].kind, GateKind::And);
        assert_eq!(circuit.gates[3].kind, GateKind::Not);
    }

    #[test]
    fn gate_counts() {
        let circuit_str = "\
4 10
2 3 3
1 2
2 1 0 3 6 XOR
2 1 1 4 7 AND
2 1 2 5 8 XOR
2 1 6 7 9 AND
";
        let circuit = BristolCircuit::parse(circuit_str).unwrap();
        assert_eq!(circuit.nonlinear_gate_count(), 2);
        assert_eq!(circuit.linear_gate_count(), 2);
    }

    #[test]
    fn extended_circuit_upgrade_count() {
        let circuit_str = "\
2 6
1 2
1 2
2 1 0 1 4 XOR
2 1 2 3 5 AND
";
        let base = BristolCircuit::parse(circuit_str).unwrap();
        let wire_levels = vec![Level::Additive; 6];
        let mut ext = ExtendedCircuit::new(base, wire_levels, 1.0);

        ext.upgrade_gates.push((
            1,
            Gate {
                kind: GateKind::Upgrade {
                    from: Level::Additive,
                    to: Level::Boolean,
                },
                inputs: vec![4],
                output: 4,
                level: Level::Boolean,
            },
        ));

        assert_eq!(ext.total_gate_count(), 3);
        assert_eq!(ext.upgrade_gate_count(), 1);
    }

    #[test]
    fn builtin_aes128() {
        let circuit = builtin_circuit("aes128").unwrap();
        assert_eq!(circuit.num_gates, 6800);
        assert_eq!(circuit.total_input_wires(), 256);
        assert_eq!(circuit.total_output_wires(), 128);
    }

    #[test]
    fn builtin_unknown_errors() {
        assert!(builtin_circuit("unknown").is_err());
    }
}
