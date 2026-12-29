// Aptos idioms are syntax here, not a claim about account execution or authorization.
module 0xCAFE::audit_log {
    use std::signer;
    use aptos_framework::event;
    use aptos_std::string_utils::{Self as formatting, format1};

    #[event]
    struct LedgerEntry has drop, store {
        payload: vector<u8>,
        epoch: u64,
    }

    const MAX_SIZE: u64 = 4096;

    /// Attributes and nested /* comments */ do not hide a call.
    public entry fun publish(account: &signer, payload: vector<u8>, epoch: u64) {
        let message: vector<u8> = payload;
        let size = vector::length(&message);
        let unused = signer::address_of(account);
        event::emit(LedgerEntry { payload: message, epoch });
        audit(size);
        if (size > MAX_SIZE) abort 100;
    }

    fun audit(size: u64): u64 {
        return size;
    }

    public(script) fun automated_payment_script(account: &signer, payload: vector<u8>) {
        let text = formatting::format1(b"length: {}", payload);
        event::emit(pledge(text));
    }

    fun generic_limit<T: drop + store>(value: T): u64 {
        abort 0;
    }

    fun unrelated_emitter(value: u64) {
        project::emit(value);
    }
}
