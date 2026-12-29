use core::dict::{Felt252Dict, Felt252DictTrait};

struct Counter {
    value: felt252,
}

trait CounterOps {
    fn read(self: @Counter) -> felt252;
}

impl CounterImpl of CounterOps {
    fn read(ref self: ContractState) {
        let current = self.value;
        self.value = current;
    }
}
