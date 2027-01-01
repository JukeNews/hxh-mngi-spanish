# Separate Linux ARM64 optional synthetic punctuation proof

This branch uses the exact unchanged generic punctuation source and independent
102-case fixture previously verified on native Windows x64
(`53bfcd6f96e641113cc127c43aaacb5f6b946910`) and macOS ARM64
(`790680f4ddf57ee59ff817291173043fd0ace4ce`).
It imports the existing Mac proof's pinned oracle and receipt checks and
uses the exact official Linux ARM64 Blood 0.0.30 archive profile and identical
shared archive census helper from JukeNews/arm64-portkit
@`e679a7815f0d6a8bdde395b013c571408aa3b3d0`.
Existing source, compiler history and repository license remain unchanged.

A native ARM64 ELF caller/compiler/CLI is required; every child executes the
same sealed generic fixture with return code and byte outputs checked.
All logic is synthetic punctuation validation only. No game or translation
data is read, no patch/distributable package is produced and no release,
application integration or performance claim is made.
