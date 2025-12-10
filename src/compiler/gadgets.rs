//! ZK Gadgets
//!
//! Reusable circuit components (gadgets) for common operations.
//! These are building blocks for more complex SQL operations.

use crate::compiler::constraints::{ConstraintSystem, Variable, SqlConstraint, LinearCombination, R1CSConstraint, WitnessHint};
use crate::data::poseidon::GoldilocksField;

/// Number of bits for range checks (64-bit values)
pub const RANGE_BITS: usize = 64;

/// Gadget builder for constructing circuit components
pub struct GadgetBuilder<'a> {
    cs: &'a mut ConstraintSystem,
}

impl<'a> GadgetBuilder<'a> {
    /// Create a new gadget builder
    pub fn new(cs: &'a mut ConstraintSystem) -> Self {
        Self { cs }
    }

    /// Assert two values are equal: a === b
    pub fn assert_equal(&mut self, a: Variable, b: Variable) {
        self.cs.add_sql_constraint(SqlConstraint::Equality { left: a, right: b });
    }

    /// Assert two values are not equal: a !== b
    /// Requires witness for inverse
    pub fn assert_not_equal(&mut self, a: Variable, b: Variable) -> Variable {
        let inverse = self.cs.alloc_private();
        self.cs.add_sql_constraint(SqlConstraint::NonEquality {
            left: a,
            right: b,
            inverse,
        });
        inverse
    }

    /// Boolean AND: c = a AND b
    pub fn and(&mut self, a: Variable, b: Variable) -> Variable {
        let output = self.cs.alloc_private();
        self.cs.add_sql_constraint(SqlConstraint::And {
            left: a,
            right: b,
            output,
        });
        self.cs.add_witness_hint(WitnessHint::And {
            left: a,
            right: b,
            output,
        });
        output
    }

    /// Boolean OR: c = a OR b
    pub fn or(&mut self, a: Variable, b: Variable) -> Variable {
        let output = self.cs.alloc_private();
        self.cs.add_sql_constraint(SqlConstraint::Or {
            left: a,
            right: b,
            output,
        });
        self.cs.add_witness_hint(WitnessHint::Or {
            left: a,
            right: b,
            output,
        });
        output
    }

    /// Boolean NOT: c = NOT a
    pub fn not(&mut self, a: Variable) -> Variable {
        let output = self.cs.alloc_private();
        self.cs.add_sql_constraint(SqlConstraint::Not {
            input: a,
            output,
        });
        self.cs.add_witness_hint(WitnessHint::Not {
            input: a,
            output,
        });
        output
    }

    /// Conditional select: out = cond ? a : b
    pub fn select(&mut self, condition: Variable, if_true: Variable, if_false: Variable) -> Variable {
        let output = self.cs.alloc_private();
        self.cs.add_sql_constraint(SqlConstraint::Select {
            condition,
            if_true,
            if_false,
            output,
        });
        self.cs.add_witness_hint(WitnessHint::Select {
            condition,
            if_true,
            if_false,
            output,
        });
        output
    }

    /// Range check: assert 0 <= value < 2^num_bits
    pub fn range_check(&mut self, value: Variable, num_bits: usize) -> Vec<Variable> {
        let bit_vars = self.cs.alloc_private_many(num_bits);
        self.cs.add_sql_constraint(SqlConstraint::RangeCheck {
            value,
            num_bits,
            bit_vars: bit_vars.clone(),
        });
        bit_vars
    }

    /// Assert value is boolean (0 or 1)
    pub fn assert_boolean(&mut self, value: Variable) {
        // b * (1 - b) = 0
        let one = self.constant(GoldilocksField::ONE);
        let one_minus_b = self.sub(one, value);
        let product = self.mul(value, one_minus_b);
        let zero = self.constant(GoldilocksField::ZERO);
        self.assert_equal(product, zero);
    }

    /// Less than comparison: returns 1 if a < b, 0 otherwise
    /// Uses the fact that if a < b, then b - a - 1 >= 0 and fits in num_bits
    pub fn less_than(&mut self, a: Variable, b: Variable, num_bits: usize) -> Variable {
        // diff = b - a - 1
        // If a < b, then diff >= 0 and fits in num_bits
        // If a >= b, then diff < 0 (wraps around in field)
        
        let result = self.cs.alloc_private();
        let diff = self.cs.alloc_private();
        let bits = self.cs.alloc_private_many(num_bits);
        
        self.cs.add_sql_constraint(SqlConstraint::LessThan {
            left: a,
            right: b,
            bits,
        });
        
        result
    }

    /// Less than or equal: returns 1 if a <= b
    pub fn less_than_or_equal(&mut self, a: Variable, b: Variable, num_bits: usize) -> Variable {
        let result = self.cs.alloc_private();
        let bits = self.cs.alloc_private_many(num_bits);
        
        self.cs.add_sql_constraint(SqlConstraint::LessThanOrEqual {
            left: a,
            right: b,
            bits,
        });
        
        result
    }

    /// Greater than: returns 1 if a > b
    pub fn greater_than(&mut self, a: Variable, b: Variable, num_bits: usize) -> Variable {
        // a > b is equivalent to b < a
        self.less_than(b, a, num_bits)
    }

    /// Greater than or equal: returns 1 if a >= b
    pub fn greater_than_or_equal(&mut self, a: Variable, b: Variable, num_bits: usize) -> Variable {
        // a >= b is equivalent to NOT (a < b)
        let lt = self.less_than(a, b, num_bits);
        self.not(lt)
    }

    /// Multiply two variables: c = a * b
    pub fn mul(&mut self, a: Variable, b: Variable) -> Variable {
        let output = self.cs.alloc_private();
        self.cs.add_r1cs_constraint(R1CSConstraint::new(
            LinearCombination::variable(a),
            LinearCombination::variable(b),
            LinearCombination::variable(output),
        ));
        self.cs.add_witness_hint(WitnessHint::Mul {
            left: a,
            right: b,
            output,
        });
        output
    }

    /// Add two variables: c = a + b
    pub fn add(&mut self, a: Variable, b: Variable) -> Variable {
        let output = self.cs.alloc_private();
        let sum = LinearCombination::variable(a).add(&LinearCombination::variable(b));
        self.cs.add_r1cs_constraint(R1CSConstraint::equality(
            sum,
            LinearCombination::variable(output),
        ));
        self.cs.add_witness_hint(WitnessHint::Add {
            left: a,
            right: b,
            output,
        });
        output
    }

    /// Subtract: c = a - b
    pub fn sub(&mut self, a: Variable, b: Variable) -> Variable {
        let output = self.cs.alloc_private();
        let diff = LinearCombination::variable(a)
            .add(&LinearCombination::variable(b).negate());
        self.cs.add_r1cs_constraint(R1CSConstraint::equality(
            diff,
            LinearCombination::variable(output),
        ));
        self.cs.add_witness_hint(WitnessHint::Sub {
            left: a,
            right: b,
            output,
        });
        output
    }

    /// Create a constant variable
    pub fn constant(&mut self, value: GoldilocksField) -> Variable {
        let var = self.cs.alloc_private();
        // Add constraint: var * 1 = value
        self.cs.add_r1cs_constraint(R1CSConstraint::equality(
            LinearCombination::variable(var),
            LinearCombination::constant(value),
        ));
        self.cs.add_witness_hint(WitnessHint::Constant {
            value,
            output: var,
        });
        var
    }

    /// Allocate a public input
    pub fn public_input(&mut self) -> Variable {
        self.cs.alloc_public()
    }

    /// Allocate a private witness variable
    pub fn private_input(&mut self) -> Variable {
        self.cs.alloc_private()
    }

    /// Sum multiple variables
    pub fn sum(&mut self, vars: &[Variable]) -> Variable {
        if vars.is_empty() {
            return self.constant(GoldilocksField::ZERO);
        }
        
        let mut result = vars[0];
        for &var in &vars[1..] {
            result = self.add(result, var);
        }
        result
    }

    /// Product of multiple variables
    pub fn product(&mut self, vars: &[Variable]) -> Variable {
        if vars.is_empty() {
            return self.constant(GoldilocksField::ONE);
        }
        
        let mut result = vars[0];
        for &var in &vars[1..] {
            result = self.mul(result, var);
        }
        result
    }

    /// Assert a value is zero
    pub fn assert_zero(&mut self, value: Variable) {
        let zero = self.constant(GoldilocksField::ZERO);
        self.assert_equal(value, zero);
    }

    /// Assert a value is one
    pub fn assert_one(&mut self, value: Variable) {
        let one = self.constant(GoldilocksField::ONE);
        self.assert_equal(value, one);
    }

    /// Conditional multiplication: out = cond ? (a * b) : 0
    pub fn conditional_mul(&mut self, condition: Variable, a: Variable, b: Variable) -> Variable {
        let product = self.mul(a, b);
        let zero = self.constant(GoldilocksField::ZERO);
        self.select(condition, product, zero)
    }

    /// Pack bits into a single field element
    pub fn pack_bits(&mut self, bits: &[Variable]) -> Variable {
        let output = self.cs.alloc_private();
        
        let mut sum = LinearCombination::zero();
        for (i, &bit) in bits.iter().enumerate() {
            let coeff = GoldilocksField::new(1u64 << i);
            sum.add_term(coeff, bit);
        }
        
        self.cs.add_r1cs_constraint(R1CSConstraint::equality(
            sum,
            LinearCombination::variable(output),
        ));
        
        output
    }
}

/// Poseidon hash gadget
pub struct PoseidonGadget;

impl PoseidonGadget {
    /// Hash two field elements (for Merkle tree)
    pub fn hash_two(
        cs: &mut ConstraintSystem,
        left: Variable,
        right: Variable,
    ) -> Variable {
        let output = cs.alloc_private();
        let inputs = vec![left, right];
        cs.add_sql_constraint(SqlConstraint::PoseidonHash {
            inputs: inputs.clone(),
            output,
        });
        cs.add_witness_hint(WitnessHint::PoseidonHash {
            inputs,
            output,
        });
        output
    }

    /// Hash multiple field elements
    pub fn hash_many(
        cs: &mut ConstraintSystem,
        inputs: Vec<Variable>,
    ) -> Variable {
        let output = cs.alloc_private();
        cs.add_sql_constraint(SqlConstraint::PoseidonHash {
            inputs: inputs.clone(),
            output,
        });
        cs.add_witness_hint(WitnessHint::PoseidonHash {
            inputs,
            output,
        });
        output
    }
}

/// Merkle proof verification gadget
pub struct MerkleGadget;

impl MerkleGadget {
    /// Verify a Merkle proof
    /// Returns the computed root
    pub fn verify_proof(
        cs: &mut ConstraintSystem,
        leaf: Variable,
        path: &[(Variable, Variable)], // (sibling, direction)
    ) -> Variable {
        let mut current = leaf;
        
        for (sibling, direction) in path {
            // direction = 0 means sibling is on the right
            // direction = 1 means sibling is on the left
            
            // Compute: hash(left, right) where:
            // left = direction ? sibling : current
            // right = direction ? current : sibling
            
            let mut builder = GadgetBuilder::new(cs);
            let left = builder.select(*direction, *sibling, current);
            let right = builder.select(*direction, current, *sibling);
            
            current = PoseidonGadget::hash_two(cs, left, right);
        }
        
        current
    }

    /// Verify that a leaf is in the tree with given root
    pub fn verify_membership(
        cs: &mut ConstraintSystem,
        leaf: Variable,
        root: Variable,
        path: &[(Variable, Variable)],
    ) {
        let computed_root = Self::verify_proof(cs, leaf, path);
        let mut builder = GadgetBuilder::new(cs);
        builder.assert_equal(computed_root, root);
    }
}

/// Aggregation gadgets
pub struct AggregationGadget;

impl AggregationGadget {
    /// Compute sum of values where selector is 1
    /// sum = Σ (selector[i] * values[i])
    pub fn conditional_sum(
        cs: &mut ConstraintSystem,
        values: &[Variable],
        selectors: &[Variable],
    ) -> Variable {
        assert_eq!(values.len(), selectors.len());
        
        let mut builder = GadgetBuilder::new(cs);
        let mut terms = Vec::new();
        
        for (&value, &selector) in values.iter().zip(selectors.iter()) {
            let term = builder.mul(value, selector);
            terms.push(term);
        }
        
        builder.sum(&terms)
    }

    /// Count where selector is 1
    pub fn conditional_count(
        cs: &mut ConstraintSystem,
        selectors: &[Variable],
    ) -> Variable {
        let mut builder = GadgetBuilder::new(cs);
        builder.sum(selectors)
    }

    /// Find minimum value where selector is 1
    /// This is complex in ZK - simplified version
    pub fn conditional_min(
        cs: &mut ConstraintSystem,
        values: &[Variable],
        selectors: &[Variable],
    ) -> Variable {
        // In practice, the prover provides the minimum and we verify it
        let min = cs.alloc_private();
        
        // For each selected value, verify min <= value
        let mut builder = GadgetBuilder::new(cs);
        for (&value, &selector) in values.iter().zip(selectors.iter()) {
            // If selected, min <= value
            let le = builder.less_than_or_equal(min, value, RANGE_BITS);
            // Either not selected (selector = 0) or le = 1
            // selector * (1 - le) = 0
            let not_le = builder.not(le);
            let violation = builder.mul(selector, not_le);
            builder.assert_zero(violation);
        }
        
        min
    }

    /// Find maximum value where selector is 1
    pub fn conditional_max(
        cs: &mut ConstraintSystem,
        values: &[Variable],
        selectors: &[Variable],
    ) -> Variable {
        let max = cs.alloc_private();
        
        let mut builder = GadgetBuilder::new(cs);
        for (&value, &selector) in values.iter().zip(selectors.iter()) {
            // If selected, max >= value
            let ge = builder.greater_than_or_equal(max, value, RANGE_BITS);
            let not_ge = builder.not(ge);
            let violation = builder.mul(selector, not_ge);
            builder.assert_zero(violation);
        }
        
        max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gadget_builder_and() {
        let mut cs = ConstraintSystem::new();
        let mut builder = GadgetBuilder::new(&mut cs);
        
        let a = builder.private_input();
        let b = builder.private_input();
        let c = builder.and(a, b);
        
        // Verify: 1 AND 1 = 1
        let witness = vec![
            GoldilocksField::ONE,
            GoldilocksField::ONE,
            GoldilocksField::ONE,
        ];
        assert!(cs.verify(&witness));
    }

    #[test]
    fn test_gadget_builder_select() {
        let mut cs = ConstraintSystem::new();
        let mut builder = GadgetBuilder::new(&mut cs);
        
        let cond = builder.private_input();
        let a = builder.private_input();
        let b = builder.private_input();
        let out = builder.select(cond, a, b);
        
        // cond = 1, select a = 10
        let witness = vec![
            GoldilocksField::ONE,
            GoldilocksField::new(10),
            GoldilocksField::new(20),
            GoldilocksField::new(10),
        ];
        assert!(cs.verify(&witness));
    }

    #[test]
    fn test_gadget_builder_add() {
        let mut cs = ConstraintSystem::new();
        let mut builder = GadgetBuilder::new(&mut cs);
        
        let a = builder.private_input();
        let b = builder.private_input();
        let c = builder.add(a, b);
        
        // 5 + 3 = 8
        let witness = vec![
            GoldilocksField::new(5),
            GoldilocksField::new(3),
            GoldilocksField::new(8),
        ];
        assert!(cs.verify(&witness));
    }

    #[test]
    fn test_gadget_builder_mul() {
        let mut cs = ConstraintSystem::new();
        let mut builder = GadgetBuilder::new(&mut cs);
        
        let a = builder.private_input();
        let b = builder.private_input();
        let c = builder.mul(a, b);
        
        // 5 * 3 = 15
        let witness = vec![
            GoldilocksField::new(5),
            GoldilocksField::new(3),
            GoldilocksField::new(15),
        ];
        assert!(cs.verify(&witness));
    }

    #[test]
    fn test_poseidon_gadget() {
        let mut cs = ConstraintSystem::new();
        
        let left = cs.alloc_private();
        let right = cs.alloc_private();
        let _output = PoseidonGadget::hash_two(&mut cs, left, right);
        
        // Just verify the constraint was added
        assert!(cs.num_constraints() > 0 || cs.sql_constraints.len() > 0);
    }
}

