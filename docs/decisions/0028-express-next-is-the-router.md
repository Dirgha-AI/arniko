# 0028. Express's `next` is a call into the router, not a call through a value

- **Status:** Proposed
- **Date:** 2026-12-03
- **Governs:** `src/graph/`
- **Decision owner:** Department 2 — Code graph and analysis

## Context

`src/graph/build.ts` (`isDynamic`) reads a call to a parameter of the calling
function as a call through a value. One such site in reachable code makes every
`unreachable` in the repository unsupportable (decision 0004). An Express handler
is `(req, res, next)`, or `(err, req, res, next)` for an error handler, and
`next()` is how it hands the request on.

On OWASP Juice Shop, after D-035 to D-038, 72 call sites in reachable code named
no function the graph could follow, and most were `next`. Of all such sites
outside the frontend, 86 were `next` and 29 were of any other kind. So no
Express application can get an `unreachable` answer while `next` is a value.

What `next` calls is Express's router. The router runs the next handler
registered for the request, and a registered handler is an entry point. So
`next` reaches nothing the entry points do not already reach.

That holds only when the graph reads every registration, and several were not
(`src/graph/parse/typescript.ts`, `recordRoute`). A factory without a path,
`app.use(audit())`, made no entry, and neither did a factory called as a method,
`app.use(security.isAuthorized())`. A handler after the first in one
registration, `app.get('/x', check, respond)`, was dropped, and so was every
handler of `app.route('/x').get(show)`.

The rejected alternative is to keep `next` open. It is honest and it leaves the
state `unreachable` out of reach for every Express application, which is the
condition the AGENTS.md invariant calls useless.

## Decision

In an Express entry point, a call to its third parameter of three, or its
fourth of four, is the router's continuation and is read as external. The
parser makes every handler of a registration an entry, factories and
`app.route(path)` chains included. A `next` anywhere else stays a call through
a value.

## Consequences

- Allowed: `unreachable` in an Express application whose remaining open sites
  were its own `next` calls.
- Allowed: middleware returned by a factory is an entry point, so a sink in it is
  `reachable` rather than masked by the open sites.
- Forbidden: treating a parameter named `next` as external by its name alone. The
  rule is keyed to the entry, and the position, not the spelling.
- Cost: a registration the parser does not read becomes a missing entry, and a
  sink in that handler can answer `unreachable`. Before, an open `next` site hid
  that gap. The unread shapes are named in `docs/defects.md` (D-039): handlers
  passed in an array or through a variable, and registrations through a
  framework other than Express. Department 2 pays this, and closes a shape when
  a scan finds one.

## What would reverse this

A measured false `unreachable` on a sink in an Express handler the parser did not
register. Then the rule needs a guard: keep `next` open while any registration
argument in the repository was left unread.
