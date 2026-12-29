mod outer {
    use super::{normalize as canonical, LIMIT};

    #[executable]
    fn select(input: felt252) -> felt252 {
        let mut output = helper(input);
        if input == LIMIT {
            output = outer::index(input);
        }
        return output;
    }
}
