use core::fmt::{Debug, Formatter};

struct Container<T> {
    value: T,
}

impl ContainerDrop<T> of Drop<Container<T>> {
    fn drop(self: Container<T>) {
        println!("unsupported macro");
        drop_call();
    }
}
