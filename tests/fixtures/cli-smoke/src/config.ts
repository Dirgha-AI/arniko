// A repository small enough to scan in a second, holding one credential-shaped
// string. The CLI integration tests spawn the built binary against this
// directory, the way a user runs it against their own project.
export const CONFIG = {
  awsKey: 'AKIA' + 'IOSFODNN7EXAMPLE',
};

export function region(): string {
  return 'eu-west-1';
}
