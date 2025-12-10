//! ZK Constraint Definitions
//!
//! Defines the arithmetic constraints used in ZK circuits.
//! These constraints represent SQL operations in a ZK-friendly format.

use crate::data::poseidon::GoldilocksField;
use serde::{Deserialize, Serialize};

/// A variable in the constraint system
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Variable {
    /// Variable index in the witness
    pub index: usize,
    /// Is this a public input?
    pub is_public: bool,
}

impl Variable {
    pub fn new(index: usize, is_public: bool) -> Self {
        Self { index, is_public }
    }

    pub fn private(index: usize) -> Self {
        Self::new(index, false)
    }

    pub fn public(index: usize) -> Self {
        Self::new(index, true)
    }
}

/// A linear combination: c0 + c1*v1 + c2*v2 + ...
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinearCombination {
    /// Constant term
    pub constant: GoldilocksField,
    /// Variable terms: (coefficient, variable)
    pub terms: Vec<(GoldilocksField, Variable)>,
}

impl LinearCombination {
    /// Create a zero linear combination
    pub fn zero() -> Self {
        Self {
            constant: GoldilocksField::ZERO,
            terms: Vec::new(),
        }
    }

    /// Create from a constant
    pub fn constant(value: GoldilocksField) -> Self {
        Self {
            constant: value,
            terms: Vec::new(),
        }
    }

    /// Create from a single variable
    pub fn variable(var: Variable) -> Self {
        Self {
            constant: GoldilocksField::ZERO,
            terms: vec![(GoldilocksField::ONE, var)],
        }
    }

    /// Add a term
    pub fn add_term(&mut self, coeff: GoldilocksField, var: Variable) {
        self.terms.push((coeff, var));
    }

    /// Add a constant
    pub fn add_constant(&mut self, value: GoldilocksField) {
        self.constant = self.constant.add(&value);
    }

    /// Negate the linear combination
    pub fn negate(&self) -> Self {
        let neg_one = GoldilocksField::new(crate::data::poseidon::GOLDILOCKS_PRIME - 1);
        Self {
            constant: self.constant.mul(&neg_one),
            terms: self.terms.iter()
                .map(|(c, v)| (c.mul(&neg_one), *v))
                .collect(),
        }
    }

    /// Add two linear combinations
    pub fn add(&self, other: &Self) -> Self {
        let mut result = self.clone();
        result.constant = result.constant.add(&other.constant);
        result.terms.extend(other.terms.iter().cloned());
        result
    }

    /// Evaluate with given witness values
    pub fn evaluate(&self, witness: &[GoldilocksField]) -> GoldilocksField {
        let mut result = self.constant;
        for (coeff, var) in &self.terms {
            let value = witness.get(var.index).copied().unwrap_or(GoldilocksField::ZERO);
            result = result.add(&coeff.mul(&value));
        }
        result
    }
}

/// R1CS constraint: A * B = C
/// where A, B, C are linear combinations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct R1CSConstraint {
    pub a: LinearCombination,
    pub b: LinearCombination,
    pub c: LinearCombination,
}

impl R1CSConstraint {
    /// Create a new R1CS constraint
    pub fn new(a: LinearCombination, b: LinearCombination, c: LinearCombination) -> Self {
        Self { a, b, c }
    }

    /// Create equality constraint: a === b (represented as a * 1 = b)
    pub fn equality(a: LinearCombination, b: LinearCombination) -> Self {
        Self {
            a,
            b: LinearCombination::constant(GoldilocksField::ONE),
            c: b,
        }
    }

    /// Verify the constraint with given witness
    pub fn verify(&self, witness: &[GoldilocksField]) -> bool {
        let a_val = self.a.evaluate(witness);
        let b_val = self.b.evaluate(witness);
        let c_val = self.c.evaluate(witness);
        
        a_val.mul(&b_val) == c_val
    }
}

/// Constraint type for SQL operations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SqlConstraint {
    /// Equality: a - b = 0
    Equality {
        left: Variable,
        right: Variable,
    },
    /// Non-equality: (a - b) * inv(a - b) = 1
    NonEquality {
        left: Variable,
        right: Variable,
        /// Inverse witness variable
        inverse: Variable,
    },
    /// Less than: a < b (using bit decomposition)
    LessThan {
        left: Variable,
        right: Variable,
        /// Bit decomposition variables
        bits: Vec<Variable>,
    },
    /// Less than or equal: a <= b
    LessThanOrEqual {
        left: Variable,
        right: Variable,
        bits: Vec<Variable>,
    },
    /// Greater than: a > b
    GreaterThan {
        left: Variable,
        right: Variable,
        bits: Vec<Variable>,
    },
    /// Greater than or equal: a >= b
    GreaterThanOrEqual {
        left: Variable,
        right: Variable,
        bits: Vec<Variable>,
    },
    /// Boolean AND: c = a * b
    And {
        left: Variable,
        right: Variable,
        output: Variable,
    },
    /// Boolean OR: c = a + b - a*b
    Or {
        left: Variable,
        right: Variable,
        output: Variable,
    },
    /// Boolean NOT: c = 1 - a
    Not {
        input: Variable,
        output: Variable,
    },
    /// Conditional select: out = cond ? a : b
    Select {
        condition: Variable,
        if_true: Variable,
        if_false: Variable,
        output: Variable,
    },
    /// Range check: 0 <= a < 2^bits
    RangeCheck {
        value: Variable,
        num_bits: usize,
        bit_vars: Vec<Variable>,
    },
    /// Merkle path verification
    MerkleProof {
        leaf: Variable,
        root: Variable,
        path: Vec<(Variable, Variable)>, // (sibling, direction)
    },
    /// Poseidon hash: out = H(inputs)
    PoseidonHash {
        inputs: Vec<Variable>,
        output: Variable,
    },
}

impl SqlConstraint {
    /// Convert to R1CS constraints
    pub fn to_r1cs(&self) -> Vec<R1CSConstraint> {
        match self {
            SqlConstraint::Equality { left, right } => {
                // a - b = 0 => a * 1 = b
                vec![R1CSConstraint::equality(
                    LinearCombination::variable(*left),
                    LinearCombination::variable(*right),
                )]
            }
            SqlConstraint::NonEquality { left, right, inverse } => {
                // (a - b) * inv = 1
                let diff = LinearCombination::variable(*left)
                    .add(&LinearCombination::variable(*right).negate());
                vec![R1CSConstraint::new(
                    diff,
                    LinearCombination::variable(*inverse),
                    LinearCombination::constant(GoldilocksField::ONE),
                )]
            }
            SqlConstraint::And { left, right, output } => {
                // c = a * b
                vec![R1CSConstraint::new(
                    LinearCombination::variable(*left),
                    LinearCombination::variable(*right),
                    LinearCombination::variable(*output),
                )]
            }
            SqlConstraint::Or { left, right, output } => {
                // c = a + b - a*b
                // Rewrite as: a*b = a + b - c
                let mut rhs = LinearCombination::variable(*left);
                rhs = rhs.add(&LinearCombination::variable(*right));
                rhs = rhs.add(&LinearCombination::variable(*output).negate());
                
                vec![R1CSConstraint::new(
                    LinearCombination::variable(*left),
                    LinearCombination::variable(*right),
                    rhs,
                )]
            }
            SqlConstraint::Not { input, output } => {
                // c = 1 - a => a + c = 1
                let mut sum = LinearCombination::variable(*input);
                sum = sum.add(&LinearCombination::variable(*output));
                
                vec![R1CSConstraint::equality(
                    sum,
                    LinearCombination::constant(GoldilocksField::ONE),
                )]
            }
            SqlConstraint::Select { condition, if_true, if_false, output } => {
                // out = cond * a + (1 - cond) * b
                // out = cond * a + b - cond * b
                // out - b = cond * (a - b)
                let mut lhs = LinearCombination::variable(*output);
                lhs = lhs.add(&LinearCombination::variable(*if_false).negate());
                
                let mut diff = LinearCombination::variable(*if_true);
                diff = diff.add(&LinearCombination::variable(*if_false).negate());
                
                vec![R1CSConstraint::new(
                    LinearCombination::variable(*condition),
                    diff,
                    lhs,
                )]
            }
            SqlConstraint::RangeCheck { value, num_bits, bit_vars } => {
                let mut constraints = Vec::new();
                
                // Each bit must be 0 or 1: b * (1 - b) = 0
                for &bit in bit_vars {
                    let one_minus_b = LinearCombination::constant(GoldilocksField::ONE)
                        .add(&LinearCombination::variable(bit).negate());
                    constraints.push(R1CSConstraint::new(
                        LinearCombination::variable(bit),
                        one_minus_b,
                        LinearCombination::zero(),
                    ));
                }
                
                // Sum of bits * 2^i = value
                let mut sum = LinearCombination::zero();
                for (i, &bit) in bit_vars.iter().enumerate() {
                    let coeff = GoldilocksField::new(1u64 << i);
                    sum.add_term(coeff, bit);
                }
                
                constraints.push(R1CSConstraint::equality(
                    sum,
                    LinearCombination::variable(*value),
                ));
                
                constraints
            }
            // Complex constraints (Merkle, Poseidon) would require more elaborate handling
            _ => Vec::new(),
        }
    }

    /// Get all variables used in this constraint
    pub fn variables(&self) -> Vec<Variable> {
        match self {
            SqlConstraint::Equality { left, right } => vec![*left, *right],
            SqlConstraint::NonEquality { left, right, inverse } => vec![*left, *right, *inverse],
            SqlConstraint::LessThan { left, right, bits } |
            SqlConstraint::LessThanOrEqual { left, right, bits } |
            SqlConstraint::GreaterThan { left, right, bits } |
            SqlConstraint::GreaterThanOrEqual { left, right, bits } => {
                let mut vars = vec![*left, *right];
                vars.extend(bits.iter().cloned());
                vars
            }
            SqlConstraint::And { left, right, output } |
            SqlConstraint::Or { left, right, output } => vec![*left, *right, *output],
            SqlConstraint::Not { input, output } => vec![*input, *output],
            SqlConstraint::Select { condition, if_true, if_false, output } => {
                vec![*condition, *if_true, *if_false, *output]
            }
            SqlConstraint::RangeCheck { value, bit_vars, .. } => {
                let mut vars = vec![*value];
                vars.extend(bit_vars.iter().cloned());
                vars
            }
            SqlConstraint::MerkleProof { leaf, root, path } => {
                let mut vars = vec![*leaf, *root];
                for (sibling, direction) in path {
                    vars.push(*sibling);
                    vars.push(*direction);
                }
                vars
            }
            SqlConstraint::PoseidonHash { inputs, output } => {
                let mut vars = inputs.clone();
                vars.push(*output);
                vars
            }
        }
    }
}

/// Constraint system for a complete circuit
#[derive(Debug, Clone, Default)]
pub struct ConstraintSystem {
    /// Number of variables
    pub num_variables: usize,
    /// Number of public inputs
    pub num_public_inputs: usize,
    /// SQL-level constraints
    pub sql_constraints: Vec<SqlConstraint>,
    /// R1CS constraints
    pub r1cs_constraints: Vec<R1CSConstraint>,
    /// Witness computation hints for intermediate variables
    pub witness_hints: Vec<WitnessHint>,
}

/// Hint for computing intermediate witness values
#[derive(Debug, Clone)]
pub enum WitnessHint {
    /// output = left + right
    Add { left: Variable, right: Variable, output: Variable },
    /// output = left - right
    Sub { left: Variable, right: Variable, output: Variable },
    /// output = left * right
    Mul { left: Variable, right: Variable, output: Variable },
    /// output = constant
    Constant { value: GoldilocksField, output: Variable },
    /// output = 1 - input
    Not { input: Variable, output: Variable },
    /// output = left * right (boolean AND)
    And { left: Variable, right: Variable, output: Variable },
    /// output = left + right - left * right (boolean OR)
    Or { left: Variable, right: Variable, output: Variable },
    /// output = cond ? if_true : if_false
    Select { condition: Variable, if_true: Variable, if_false: Variable, output: Variable },
    /// output = 1 if input == 0, else 0
    IsZero { input: Variable, output: Variable, inverse: Variable },
    /// output = H(inputs)
    PoseidonHash { inputs: Vec<Variable>, output: Variable },
}

impl ConstraintSystem {
    /// Create a new empty constraint system
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocate a new private variable
    pub fn alloc_private(&mut self) -> Variable {
        let var = Variable::private(self.num_variables);
        self.num_variables += 1;
        var
    }

    /// Allocate a new public input variable
    pub fn alloc_public(&mut self) -> Variable {
        let var = Variable::public(self.num_variables);
        self.num_variables += 1;
        self.num_public_inputs += 1;
        var
    }

    /// Allocate multiple private variables
    pub fn alloc_private_many(&mut self, count: usize) -> Vec<Variable> {
        (0..count).map(|_| self.alloc_private()).collect()
    }

    /// Add a SQL constraint
    pub fn add_sql_constraint(&mut self, constraint: SqlConstraint) {
        // Convert to R1CS and add
        let r1cs = constraint.to_r1cs();
        self.r1cs_constraints.extend(r1cs);
        self.sql_constraints.push(constraint);
    }

    /// Add a raw R1CS constraint
    pub fn add_r1cs_constraint(&mut self, constraint: R1CSConstraint) {
        self.r1cs_constraints.push(constraint);
    }

    /// Add a witness computation hint
    pub fn add_witness_hint(&mut self, hint: WitnessHint) {
        self.witness_hints.push(hint);
    }

    /// Verify all constraints with given witness
    pub fn verify(&self, witness: &[GoldilocksField]) -> bool {
        if witness.len() < self.num_variables {
            return false;
        }
        
        self.r1cs_constraints.iter().all(|c| c.verify(witness))
    }

    /// Propagate witness values using hints
    /// This computes intermediate variable values from known inputs
    pub fn propagate_witness(&self, witness: &mut [GoldilocksField]) {
        use crate::data::poseidon::PoseidonHasher;
        
        for hint in &self.witness_hints {
            match hint {
                WitnessHint::Add { left, right, output } => {
                    let l = witness[left.index];
                    let r = witness[right.index];
                    witness[output.index] = l.add(&r);
                }
                WitnessHint::Sub { left, right, output } => {
                    let l = witness[left.index];
                    let r = witness[right.index];
                    witness[output.index] = l.sub(&r);
                }
                WitnessHint::Mul { left, right, output } => {
                    let l = witness[left.index];
                    let r = witness[right.index];
                    witness[output.index] = l.mul(&r);
                }
                WitnessHint::Constant { value, output } => {
                    witness[output.index] = *value;
                }
                WitnessHint::Not { input, output } => {
                    let i = witness[input.index];
                    witness[output.index] = GoldilocksField::ONE.sub(&i);
                }
                WitnessHint::And { left, right, output } => {
                    let l = witness[left.index];
                    let r = witness[right.index];
                    witness[output.index] = l.mul(&r);
                }
                WitnessHint::Or { left, right, output } => {
                    let l = witness[left.index];
                    let r = witness[right.index];
                    // a + b - a*b
                    witness[output.index] = l.add(&r).sub(&l.mul(&r));
                }
                WitnessHint::Select { condition, if_true, if_false, output } => {
                    let c = witness[condition.index];
                    let t = witness[if_true.index];
                    let f = witness[if_false.index];
                    // out = c * t + (1 - c) * f = f + c * (t - f)
                    witness[output.index] = f.add(&c.mul(&t.sub(&f)));
                }
                WitnessHint::IsZero { input, output, inverse } => {
                    let i = witness[input.index];
                    if i.0 == 0 {
                        witness[output.index] = GoldilocksField::ONE;
                        witness[inverse.index] = GoldilocksField::ZERO;
                    } else {
                        witness[output.index] = GoldilocksField::ZERO;
                        witness[inverse.index] = i.inverse().unwrap_or(GoldilocksField::ZERO);
                    }
                }
                WitnessHint::PoseidonHash { inputs, output } => {
                    let vals: Vec<GoldilocksField> = inputs.iter()
                        .map(|v| witness[v.index])
                        .collect();
                    witness[output.index] = PoseidonHasher::hash_many(&vals);
                }
            }
        }
    }

    /// Get constraint count
    pub fn num_constraints(&self) -> usize {
        self.r1cs_constraints.len()
    }

    /// Get statistics
    pub fn stats(&self) -> ConstraintStats {
        ConstraintStats {
            num_variables: self.num_variables,
            num_public_inputs: self.num_public_inputs,
            num_constraints: self.r1cs_constraints.len(),
            num_sql_constraints: self.sql_constraints.len(),
        }
    }
}

/// Constraint system statistics
#[derive(Debug, Clone)]
pub struct ConstraintStats {
    pub num_variables: usize,
    pub num_public_inputs: usize,
    pub num_constraints: usize,
    pub num_sql_constraints: usize,
}

impl std::fmt::Display for ConstraintStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "Constraint System Statistics:")?;
        writeln!(f, "  Variables: {}", self.num_variables)?;
        writeln!(f, "  Public Inputs: {}", self.num_public_inputs)?;
        writeln!(f, "  R1CS Constraints: {}", self.num_constraints)?;
        writeln!(f, "  SQL Constraints: {}", self.num_sql_constraints)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_equality_constraint() {
        let mut cs = ConstraintSystem::new();
        let a = cs.alloc_private();
        let b = cs.alloc_private();
        
        cs.add_sql_constraint(SqlConstraint::Equality { left: a, right: b });
        
        // Witness where a = b = 42
        let witness = vec![GoldilocksField::new(42), GoldilocksField::new(42)];
        assert!(cs.verify(&witness));
        
        // Witness where a != b
        let bad_witness = vec![GoldilocksField::new(42), GoldilocksField::new(43)];
        assert!(!cs.verify(&bad_witness));
    }

    #[test]
    fn test_and_constraint() {
        let mut cs = ConstraintSystem::new();
        let a = cs.alloc_private();
        let b = cs.alloc_private();
        let c = cs.alloc_private();
        
        cs.add_sql_constraint(SqlConstraint::And { left: a, right: b, output: c });
        
        // 1 AND 1 = 1
        let witness = vec![
            GoldilocksField::ONE,
            GoldilocksField::ONE,
            GoldilocksField::ONE,
        ];
        assert!(cs.verify(&witness));
        
        // 1 AND 0 = 0
        let witness = vec![
            GoldilocksField::ONE,
            GoldilocksField::ZERO,
            GoldilocksField::ZERO,
        ];
        assert!(cs.verify(&witness));
    }

    #[test]
    fn test_range_check() {
        let mut cs = ConstraintSystem::new();
        let value = cs.alloc_private();
        let bits = cs.alloc_private_many(8);
        
        cs.add_sql_constraint(SqlConstraint::RangeCheck {
            value,
            num_bits: 8,
            bit_vars: bits.clone(),
        });
        
        // Value 5 = 0b00000101
        let mut witness = vec![GoldilocksField::new(5)];
        witness.extend([1, 0, 1, 0, 0, 0, 0, 0].iter().map(|&b| GoldilocksField::new(b)));
        
        assert!(cs.verify(&witness));
    }

    #[test]
    fn test_select_constraint() {
        let mut cs = ConstraintSystem::new();
        let cond = cs.alloc_private();
        let a = cs.alloc_private();
        let b = cs.alloc_private();
        let out = cs.alloc_private();
        
        cs.add_sql_constraint(SqlConstraint::Select {
            condition: cond,
            if_true: a,
            if_false: b,
            output: out,
        });
        
        // cond = 1, a = 10, b = 20, out = 10
        let witness = vec![
            GoldilocksField::ONE,
            GoldilocksField::new(10),
            GoldilocksField::new(20),
            GoldilocksField::new(10),
        ];
        assert!(cs.verify(&witness));
        
        // cond = 0, a = 10, b = 20, out = 20
        let witness = vec![
            GoldilocksField::ZERO,
            GoldilocksField::new(10),
            GoldilocksField::new(20),
            GoldilocksField::new(20),
        ];
        assert!(cs.verify(&witness));
    }
}

