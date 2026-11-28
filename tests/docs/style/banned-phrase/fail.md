# Scanner coverage

It is worth noting that coverage depends on the corpus. A rule that matches nothing in a tree still counts as covered, because the rule ran on every file the adapter passed it.

Here's the thing about the Java pack: the numbers come from a fixed corpus. Running the pack on another tree gives another number. The page states the corpus it measured and the date it measured.

The pack checks a pull request, not just a tree. Both sides of a diff are scanned, and the report names what changed between the two.
