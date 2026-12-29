use demo::math;

const LIMIT: felt252 = 7;

fn normalize(value: felt252) -> felt252 {
    let doubled: felt252 = double(value);
    return doubled;
}

fn dispatch(value: felt252) -> felt252 {
    match value {
        _ => normalize(value),
    }
}
