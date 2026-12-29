#[starknet::interface]
trait IRunner<TContractState> {
    fn run(self: @TContractState, cmd: felt252);
}

#[starknet::contract]
mod Runner {
    use starknet::ContractAddress;
    use starknet::syscalls::library_call_syscall;

    #[storage]
    struct Storage {
        last: felt252,
    }

    #[external(v0)]
    pub fn run(ref self: ContractState, cmd: felt252, class_hash: felt252) {
        let selector = 0x1234;
        library_call_syscall(class_hash, selector, array![cmd]);
    }

    #[external(v0)]
    fn safe(ref self: ContractState) {
        library_call_syscall(0x1, 0x2, array![]);
    }

    fn helper(self: @ContractState, x: felt252) -> felt252 {
        let y = x + 1;
        y
    }
}
