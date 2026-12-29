module 0x2::vault {
  use sui::object::{Self, UID};
  use sui::tx_context::{Self, TxContext};
  use sui::transfer;

  public struct Vault has key, store {
    id: UID,
    value: u64,
  }

  public(package) fun helper<T>(value: T): T { value }

  public entry fun create(ctx: &mut TxContext): Vault {
    Vault { id: object::new(ctx), value: helper<u64>(7) }
  }

  entry fun send(vault: Vault) {
    transfer::public_transfer(vault, @0x1);
  }
}
