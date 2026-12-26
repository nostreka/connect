# Respect user agency

When designing or reviewing a feature, ask what concrete harm each restriction or repeated prompt prevents and whether a simpler safeguard would work as well. Consider the hundredth use as well as the first.

Give people safe defaults. Explain meaningful risks briefly, then honor their informed choice about their own data and how much to trust an agent. Keep that choice within the scope and duration they chose, make it easy to revoke, and protect other people’s rights.

# Change every client together

The [desktop browser, the web app](https://github.com/nostreka/nostreka) and the [mobile app](https://github.com/nostreka/mobile) all connect through this service. When a change affects what people can do or what clients send and receive, update every client where it makes sense in the same task. Phones update later than the server, so check that the installed mobile app keeps working. Link the pull requests to each other, and if a client is left out, say why.

# Releases

A `vX.Y.Z` tag on a green commit of `main` builds and publishes a release. Tags are set on a schedule when the server has changed, so don't tag or release after a merge unless you are asked to. The tag is the version. `Cargo.toml` doesn't follow it.
