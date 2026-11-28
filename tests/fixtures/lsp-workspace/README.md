# Editor fixture

A small tree the language-server tests analyse. It exists so the tests run a real
`arniko scan` over real files, rather than a hand-written document.

`app/lib/handler.js` holds the string `AKIA` inside a comment and no key, so the
repository commits no credential. The tests write the key pair into
`app/credentials.env` in a temporary copy, at run time, from parts assembled in
the test file.
