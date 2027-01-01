# Optional punctuation CLI — four-host Blood 0.0.30 native evidence

The verified component is the isolated generic punctuation validator in
`blood/hxh_text/`, independent fixture reference
`361b723cec38e8f44bf201607fff2cff439bb9e3`.
The historical 0.0.28 package manifest is unchanged; these experiments
explicitly used authenticated local official 0.0.30 compilers and matching
standard stores. The component source and 102-case synthetic oracle remain
identical across all four native runs.

| Actual native host | Exact tested commit | Successful CI | Compiler build / standard-store vintage |
| --- | --- | --- | --- |
| Windows x64 | `53bfcd6f96e641113cc127c43aaacb5f6b946910` | [53096602125](https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/53096602125) | `29ac5249` / `0a10e4f8` |
| macOS ARM64 (not translated) | `790680f4ddf57ee59ff817291173043fd0ace4ce` | [53098941061](https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/53098941061) | `76630ce8` / `0a10e4f8` |
| Linux ARM64 | `bfb197c1283d86ee9603de8825cb39878882c0ee` | [53101497776](https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/53101497776) | `a0f93d20` / `0a10e4f8` |
| Linux x86_64 | `a8f0a3217fa81a267f0a32584bd89b047c4c4350` | [53101759684](https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/53101759684) | `b47e811c` / `0a10e4f8` |

Each job passed seven tests in each of VM/dev, native/dev and native/release
(21 executions, no failed/skipped/refused tests), plus 102 actual native
CLI child processes: 24 OK, 74 punctuation messages and four usage results.
Four independent negative-receipt controls passed per host. The legacy
CLI status-zero behavior for punctuation messages and bad usage is preserved,
not represented as a successful user translation.

All four matched the same raw and normalized return-code/stdout/stderr tuple
SHA-256, with **no** CRLF differences:

`c44acedb6073daf59885a6df3233d192759409073219323c763411b51a51cb01`

All four also matched the independently sealed argv/result fixture SHA-256:

`cfe32341d6762141fe208e9255c5074e9ace8aa6b7cb3e503a1a7f5b04c58f45`

| Host | Official archive SHA-256 | Standard-store SHA-256 | Actual native executable SHA-256 |
| --- | --- | --- | --- |
| Windows x64 | `cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec` | `d38ca5365b9f53000c72fba54d249bae3fe527cb021a64beb2f229758f86518e` | `736a63048ff9bd8268a35ff80ad28112cb20df43fde5dcdb1d4dee56496bfe1e` |
| macOS ARM64 | `302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed` | `200a672d7c351b09bdfee10c856b131f05e7f9937d4a1aa6e0e0f8a2844b9024` | `9e87d73818a7e4ecb1d1675536d4fdf0fb2806d1f107e24957fa996fdb6ad699` |
| Linux ARM64 | `db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387` | `07907a13f59d6c757905e263680cfd702aa2190943c924c059077da155757414` | `ef61b910557d9b156caaa8af514c5e5c878a37a14a51b03807f680485c139d74` |
| Linux x86_64 | `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab` | `15566757746fd75ac8c4f19610eb5ddc523a4fc22cdfca8f5a33debdecf73364` | `127bddae14f1c9d6ffc5fe2f4291d71891d851a64f3fc26adf7767947b8329e0` |

The native architecture and official toolchain identity were verified per
host. Separate executable hashes are normal; the matching synthetic output
does not imply common binary compatibility. All four jobs retained log
receipts only, not downloadable product assets.

This is a source-only optional synthetic text-validation qualification,
not game testing, translation validation, patch generation, package release
or end-user installation certification. No game or translation data was
opened; no game assets, patch, distributable package or release was produced.
The normal application and release workflow are unchanged.
