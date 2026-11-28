# Scanner coverage

Coverage depends on the corpus. A rule that matches nothing in a tree still counts as covered, because the rule ran on every file the adapter passed it.

The Java pack numbers come from a fixed corpus. Running the pack on another tree gives another number. This page states the corpus it measured and the date it measured.

The pack checks both sides of a pull request. Both sides of a diff are scanned, and the report names what changed between the two.
