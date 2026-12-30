module
@[expose] public def GoalStatement : Prop := ∀ a b c : Int, a * b + b * c + c * a ≤ a ^ 2 + b ^ 2 + c ^ 2
