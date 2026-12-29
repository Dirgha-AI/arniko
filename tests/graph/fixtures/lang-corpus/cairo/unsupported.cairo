use core::fmt::{Debug, Formatter};

struct Container<T> {
    value: T,
}

impl ContainerDrop<T> of Drop<Container<T>> {
    fn drop(self: Container<T>) {
        println!("unsupported macro");
        drop_call();
        Implicit::result!{ implicit_inside(self.value) };
        Implicit::result![implicit_indexed(self.value)];
        resume_after_macros();
    }
}
