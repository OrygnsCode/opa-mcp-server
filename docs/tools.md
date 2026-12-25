# Tool reference

The 50 tools, in the groups `OPA_MCP_TOOLSETS` takes. This page is generated from
the definitions the server sends to clients.

- **`core`** ([Write, check, test and explain policies](#write-check-test-and-explain-policies)): [`rego_eval`](#rego_eval), [`rego_check`](#rego_check), [`rego_lint`](#rego_lint), [`rego_test`](#rego_test), [`rego_explain_undefined`](#rego_explain_undefined), [`rego_explain_decision`](#rego_explain_decision), [`rego_format`](#rego_format), [`rego_format_write`](#rego_format_write), [`rego_fix`](#rego_fix), [`rego_suggest_fix`](#rego_suggest_fix), [`rego_security_audit`](#rego_security_audit), [`rego_coverage_gaps`](#rego_coverage_gaps), [`rego_generate_test_skeleton`](#rego_generate_test_skeleton), [`rego_policy_diff`](#rego_policy_diff), [`rego_migrate_v1`](#rego_migrate_v1), [`rego_migrate_v2`](#rego_migrate_v2)
- **`conftest`** ([Conftest: configuration files](#conftest-configuration-files)): [`conftest_test`](#conftest_test), [`conftest_verify`](#conftest_verify), [`conftest_pull`](#conftest_pull), [`conftest_push`](#conftest_push)
- **`analysis`** ([Look into a policy](#look-into-a-policy)): [`rego_parse_ast`](#rego_parse_ast), [`rego_inspect`](#rego_inspect), [`rego_capabilities`](#rego_capabilities), [`rego_deps`](#rego_deps), [`rego_check_schema`](#rego_check_schema), [`rego_infer_input_schema`](#rego_infer_input_schema), [`rego_describe_policy`](#rego_describe_policy), [`rego_verify`](#rego_verify), [`rego_bench`](#rego_bench), [`rego_compile_query`](#rego_compile_query), [`rego_test_multiroot`](#rego_test_multiroot), [`rego_playground_share`](#rego_playground_share)
- **`bundle`** ([Bundles](#bundles)): [`opa_bundle_build`](#opa_bundle_build), [`opa_bundle_sign`](#opa_bundle_sign), [`opa_bundle_verify`](#opa_bundle_verify), [`opa_exec`](#opa_exec)
- **`server`** ([A running OPA server](#a-running-opa-server)): [`opa_query_decision`](#opa_query_decision), [`opa_compile_query`](#opa_compile_query), [`opa_list_policies`](#opa_list_policies), [`opa_get_policy`](#opa_get_policy), [`opa_put_policy`](#opa_put_policy), [`opa_delete_policy`](#opa_delete_policy), [`opa_get_data`](#opa_get_data), [`opa_put_data`](#opa_put_data), [`opa_patch_data`](#opa_patch_data), [`opa_delete_data`](#opa_delete_data), [`opa_health`](#opa_health), [`opa_status`](#opa_status), [`opa_config`](#opa_config)
- Always on: [`mcp_server_info`](#mcp_server_info)

## Write, check, test and explain policies

### `rego_eval`

Evaluate a Rego query against a policy and input with `opa eval`: run a decision, try an expression or a built-in (no policy needed), or look for ways past a policy (fail-open, bypass) by passing `inputs` with each field absent, null or of the wrong type. `defined: false` means the query had no value, which is not `false`; `hint` says so when no such rule exists. `printed` holds the policy's print() output. Why a rule has no value: rego_explain_undefined.

- `query` (string, required): Query; a rule with its full name: "data.example.allow".
- `source` (string): Policy text. Not a file path.
- `paths` (string[]): Policy and data files or folders. Inside an allowed root.
- `ignore` (string[]): Names in `paths` to leave out, `*` allowed, e.g. ["testdata"].
- `bundle` (boolean): Load `paths` as bundles (`--bundle`): data only from data.json and data.yaml.
- `input` (any): Input document: a JSON value, not a file path. Integers above 2^53 arrive rounded unless it is sent as a JSON string.
- `inputPath` (string): JSON or YAML input file. Not with `input`.
- `unknowns` (string[]): With `partial`: references to leave unknown.
- `partial` (boolean): Partial evaluation: return what is left to decide.
- `strictBuiltinErrors` (boolean): Fail on a built-in error instead of leaving the rule undefined.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).
- `inputs` (any[]): Up to 50 inputs to evaluate the same query on, in place of `input`. `batch` has one entry per input, in order: its `result` (empty when undefined) or its `error`. After an input times out the rest are `NOT_EVALUATED`.
- `profile` (boolean): Find what makes the policy slow: the 10 expressions that took longest, with counts and location. `profileTotal` is how many were timed.
- `coverage` (boolean): Which lines this evaluation reached. For a test suite: rego_coverage_gaps.

### `rego_check`

Validate that Rego policies compile: parse and type-check them with `opa check`. Returns `valid`, and `errors` with file and line. With `capabilities` set to an OPA version it answers whether the policy runs on that version, and `missing` lists what the version lacks. Style and likely bugs: rego_lint.

_Read-only._

- `source` (string): Policy text. Not with `paths`.
- `paths` (string[]): Policy files or folders. Inside an allowed root. Not with `source`.
- `strict` (boolean): Also fail on unused variables, deprecated built-ins and other strict-mode errors.
- `capabilities` (string): An OPA version such as "v1.4.0", to ask whether the policy runs there (syntax and built-ins, not behaviour), or a capabilities JSON file.
- `schemaDir` (string): JSON Schema file for `input`, or a folder of schemas that annotations name.
- `maxErrors` (integer): Stop after this many errors. OPA stops at 10.
- `bundle` (boolean): Load `paths` as bundle files or folders (`--bundle`).
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_lint`

Lint Rego with Regal: likely bugs, style, idioms, imports, performance. Returns `violations` with rule, file, line and a link to the rule; rego_suggest_fix explains them and rego_fix corrects some. Files are linted with the configuration of their project (`.regal/`). Inline `source` gets the default rules, unless `configFile` names a configuration, and no rule about where the file is. Whether it compiles: rego_check. Requires regal.

- `source` (string): Inline Rego source. Mutually exclusive with `paths`.
- `paths` (string[]): Policy files or folders to lint, inside an allowed root (OPA_MCP_ALLOWED_PATHS).
- `configFile` (string): Regal config file. Default: the one of the project `paths` are in.
- `disable` (string[]): Rules to turn off.
- `enable` (string[]): Rules to turn on.
- `disableCategory` (string[]): Categories to turn off, such as style or idiomatic.
- `enableCategory` (string[]): Categories to turn on.
- `failLevel` ("error" or "warning"): Severity at which Regal returns a non-zero exit. Default: `error`.
- `ignoreFiles` (string[]): Glob patterns to skip, besides the project's own.

### `rego_test`

Run Rego unit tests (`test_*` rules, normally in `*_test.rego`) with `opa test`, from `paths`, or inline from `source` and `tests`. Returns `allPassed`, pass/fail/skip/error counts and a record per test; a failing one carries what it printed and a short trace of what failed, with values. An `errored` test (a rule conflict or a raising built-in) is not a pass, and `allPassed` is false with any. A parameterized `test_x[case]` rule counts as one test; `parameterizedGroups` and `caseCounts` say which case failed. Uncovered lines: rego_coverage_gaps. Several independent policy roots in one repository: rego_test_multiroot.

- `paths` (string[]): Files or folders to load: the policy as well as its tests. Only what is listed is loaded. Inside an allowed root.
- `source` (string): Policy text, with or without `paths`.
- `tests` (string): Text of a test module, with or without `paths`.
- `verbose` (boolean): Return the whole trace of every failing test. Without it the first ten get a shortened one.
- `coverage` (boolean): Add `coverage` and `coveragePct`. Runs the suite twice; left out, with a warning, when a test fails or errors.
- `runPattern` (string): Run only tests whose full name, e.g. `data.authz_test.test_allow`, matches this regular expression.
- `threshold` (number): Minimum coverage percentage; below it the call returns COVERAGE_BELOW_THRESHOLD. Implies `coverage`.
- `varValues` (boolean): Same as `verbose`: traces carry the values of the variables they name.
- `ignorePatterns` (string[]): File and folder names to leave out, `*` allowed, e.g. ["testdata", "*_gen.rego"].
- `bundle` (boolean): Load the paths as bundle roots (`--bundle`), for a folder with a `.manifest`.
- `count` (integer): Repeat the suite, to catch flaky tests. Stops at the first failing repetition; `repetitions` says how many ran.
- `timeout` (string): Limit per test as a Go duration, e.g. "30s". OPA's default is 5s.
- `explain` ("fails" or "full" or "notes" or "debug"): Trace level: `fails` failing tests, `full` every test, `notes` trace() notes, `debug` everything.
- `v1Compatible` (boolean): `--v1-compatible`: v1 behaviour on an OPA older than 1.0.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).
- `strictBuiltinErrors` (boolean): Report a test as errored at its first built-in error (OPA 1.23+). Without it a call such as `to_number("ten")` leaves its rule undefined, so a must-deny test can pass for that reason alone.

### `rego_explain_undefined`

Answer "why is this allow false / deny empty / rule undefined?" in one call. Evaluates the query (e.g. "data.authz.allow") and reports, for each definition of the rule (`else` branches included), whether it matched or which condition stopped it, with the values compared, followed through helper rules and functions in any package to the condition at fault. Names missing, null and wrong-type fields and built-in errors. `queryResult` is `default` when only the `default` rule gave the value and `empty` for a set such as `deny` with no element. Read `summary` first.

- `query` (string, required): Query; a rule with its full name: "data.example.allow".
- `source` (string): Policy text. Not a file path.
- `paths` (string[]): Policy and data files or folders. Inside an allowed root.
- `ignore` (string[]): Names in `paths` to leave out, `*` allowed, e.g. ["testdata"].
- `bundle` (boolean): Load `paths` as bundles (`--bundle`): data only from data.json and data.yaml.
- `input` (any): Input document: a JSON value, not a file path. Integers above 2^53 arrive rounded unless it is sent as a JSON string.
- `inputPath` (string): JSON or YAML input file. Not with `input`.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_explain_decision`

Evaluate a Rego query and show how OPA got to the result: `explanation` (as rego_explain_undefined gives it), the definitions that gave a value (`rulesFired`, with file and line; `defaults` apart), and the evaluation as readable lines, one per place in the policy with counts: `Fail` never held, `Eval` did, `Enter`/`Exit` are the rules. For "why was this denied?" alone, rego_explain_undefined is shorter.

- `query` (string, required): Query; a rule with its full name: "data.example.allow".
- `source` (string): Policy text. Not a file path.
- `paths` (string[]): Policy and data files or folders. Inside an allowed root.
- `ignore` (string[]): Names in `paths` to leave out, `*` allowed, e.g. ["testdata"].
- `bundle` (boolean): Load `paths` as bundles (`--bundle`): data only from data.json and data.yaml.
- `input` (any): Input document: a JSON value, not a file path. Integers above 2^53 arrive rounded unless it is sent as a JSON string.
- `inputPath` (string): JSON or YAML input file. Not with `input`.
- `unknowns` (string[]): With `partial`: references to leave unknown.
- `partial` (boolean): Partial evaluation: return what is left to decide.
- `strictBuiltinErrors` (boolean): Fail on a built-in error instead of leaving the rule undefined.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_format`

Format Rego text with `opa fmt`. Returns `formatted`, and `changed`. To format files in place use rego_format_write.

_Read-only._

- `source` (string, required): Rego source.
- `v0Compatible` (boolean): Format pre-1.0 Rego, which OPA 1.x otherwise refuses, and keep its syntax (`--v0-compatible`). To convert it use rego_migrate_v1.

### `rego_format_write`

Format Rego files in place, as `opa fmt --write` does, and return the files that changed. If any file does not parse, or would say something else once formatted, none is written. For source passed as text use rego_format; rego_fix also corrects style, and can move files.

_Can change or delete what is there._

- `paths` (string[], required): Policy files or folders to format, inside an allowed root (OPA_MCP_ALLOWED_PATHS).
- `dryRun` (boolean): List the files that would change and write nothing.
- `regoV1` (boolean): Add `import rego.v1`, for files that must load in OPA before and after 1.0. Reads them as Rego from before 1.0; for files that are v1 already, set `v1Compatible` too.
- `v0Compatible` (boolean): Read and write Rego from before OPA 1.0.
- `v1Compatible` (boolean): Read Rego v1, on an OPA before 1.0 as well.

### `rego_fix`

Apply Regal's automatic fixes to policy files: formatting, `:=`, raw regex strings, redundant checks, and moving a file to the folder its package names (`newPath`). `dryRun: true` returns the diff and writes nothing. A run makes every change or none, writes only inside the allowed folders and never overwrites another file. Skip moves with `disable: ["directory-package-mismatch"]`. To format only: rego_format_write. Requires regal.

_Can change or delete what is there._

- `paths` (string[], required): Policy files or folders to fix, inside an allowed root (OPA_MCP_ALLOWED_PATHS).
- `dryRun` (boolean): Return the changes as a diff and write nothing. Do this first.
- `onConflict` ("error" or "rename"): When two files would get the same path: refuse (default), or number the second.
- `force` (boolean): No longer needed; has no effect.
- `configFile` (string): Regal config file. Default: the one of the project the files are in.
- `disable` (string[]): Rules not to fix.
- `enable` (string[]): Rules to fix even if the config disables them.
- `disableCategory` (string[]): Categories not to fix.
- `enableCategory` (string[]): Categories to fix.
- `ignoreFiles` (string[]): Glob patterns to skip, besides the project's own.

### `rego_suggest_fix`

Explain compile errors from rego_check and findings from rego_lint, and say what to change: a misspelt built-in, syntax from before OPA 1.0, an unsafe variable, a recursive rule. Pass `errors` or `violations` unchanged. One suggestion per diagnostic, with `confidence` (`low` means the message says as much) and a link to the rule's documentation.

_Read-only._

- `diagnostics` (object[], required): `errors` from rego_check or `violations` from rego_lint, unchanged.

### `rego_security_audit`

Lint policies for likely bugs (Regal's `bugs` rules and your own `security` ones) plus a few authorization mistakes: a decision that is true by default, an unverified JWT, an unanchored regex or domain match, a request to a URL from the input. It does not run the policy: finding ways past one takes rego_eval with `inputs` in which each field is absent, null or of another type. Returns findings by severity, with the fix and, where it can be stated, a value that gets through. Modules that do not parse are listed and the rest audited. Requires regal.

- `source` (string): One policy as text, in place of `paths`.
- `paths` (string[]): Policy folders or files to audit, inside an allowed root (OPA_MCP_ALLOWED_PATHS).
- `configFile` (string): Regal config file. Default: the one of the project the files are in.
- `ignoreFiles` (string[]): Glob patterns to skip, besides the project's own.

### `rego_coverage_gaps`

Run the Rego tests with coverage and list what they never reach: per file, worst first, each rule with the text of its uncovered lines, so you know which test to write next. The tests have to pass; counts and failures are in rego_test.

- `paths` (string[], required): Files or folders holding the policy and its tests. Only what is listed is loaded.
- `threshold` (number): Report only files below this coverage percentage (0-100).
- `runPattern` (string): Run only tests whose names match this regex.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_generate_test_skeleton`

Write a `*_test.rego` file for a policy: one test for each definition of each rule, with an input (and the `data` it needs) that makes the definition hold, and tests with one field missing, which show where the policy fails open. Runs the policy to see what to expect, unless it calls http.send. Every test is a `todo_test_`, which `opa test` skips and exits non-zero for: check what it expects, then rename it to `test_`. Constants and rules only used by other rules get no tests of their own.

_Read-only._

- `source` (string): Rego source. Not with `paths`.
- `paths` (string[]): Policy files or folders, searched for *.rego. Not with `source`.
- `tableStyle` (boolean): One table of cases per rule (`every tc in cases`) instead of one test per case.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_policy_diff`

Compare two versions of a policy, for instance before and after a refactor or migration: evaluate one query on both and get `equal`, both results and what differs (`changedPaths`; for a set such as deny, `added` and `removed`). Give an `input`, many `inputs`, or `explore: true`, which looks for inputs that tell the two apart and returns the smallest with the one change that matters, such as `without input.suspended: true -> undefined`, and whether B lets more through (`effect`). Without any input it does that by itself. Finding no difference is not a proof.

- `query` (string, required): What to evaluate on both, e.g. "data.example.allow" (the same rule in A and B).
- `sourceA` (string): Policy A as Rego source. Not with `pathA`.
- `pathA` (string): Policy A as a file or folder. Not with `sourceA`.
- `sourceB` (string): Policy B as Rego source. Not with `pathB`.
- `pathB` (string): Policy B as a file or folder. Not with `sourceB`.
- `input` (any): Input document (JSON).
- `inputPath` (string): Input document as a file. Not with `input`.
- `inputs` (any[]): Up to 50 input documents, in place of `input`; the result has one `batch` entry each.
- `explore` (boolean): Look for an input that tells the policies apart: the inputs given, if any, and ones built from what the policies read, each changed one field at a time. The default when no input is given; `false` compares once, without an input.
- `dataPaths` (string[]): Data or policy files or folders loaded for both sides.
- `v0CompatibleA` (boolean): Read policy A as pre-1.0 Rego, for instance to compare it with its migrated copy.
- `v0CompatibleB` (boolean): Read policy B as pre-1.0 Rego.

### `rego_migrate_v1`

Convert pre-1.0 Rego to Rego v1 and check the result: one module as `source`, or a project as `paths`, whose modules are converted together. Adds `if`, `contains` and `import rego.v1` (`opa fmt --rego-v1`), renames rules named with a word v1 reserves (`contains`, `every`, `if`, `in`) wherever they are used, and replaces built-ins v1 removed (`re_match`, `net.cidr_overlap`, `any`, `all`, `set_diff`, `cast_*`) so that behaviour stays the same, with a helper function where a rename would change it. `valid` says whether the result compiles, `errors` what is left to do by hand. Pass `inputs` to evaluate both versions and get any difference in `equivalence`; that runs the policy, http.send included. Files are changed only with `write`.

- `source` (string): Text of one Rego v0 module. Not with `paths`.
- `paths` (string[]): Policy files or folders to migrate together: what is loaded together, libraries included. Inside an allowed root.
- `write` (boolean): With `paths`: replace the files, all or none, and only if the result compiles and no input decides differently. Default: change nothing and return diffs.
- `inputs` (any[]): Up to 20 inputs to compare the two versions on: every rule that is not a function, by value and type. `[{}]` compares the project's own tests.
- `queries` (string[]): Up to 10 more expressions to compare on `inputs`, which is how functions are compared: `data.lib.label_ok(input.name)`. Use the old name of a renamed rule.
- `dataPaths` (string[]): What the policy needs and is not to be migrated here: data files it reads, and v0 modules it calls. Inside an allowed root.

### `rego_migrate_v2`

Say what changes when a policy adds `import rego.v2` (OPA 1.22), which OPA 2.0 makes the default. `not` then also holds when a value inside it is missing, so a rule can start to match: an `allow` to let an empty request through, a `deny` to catch it. The policy is compared with itself on inputs built from what it reads; each difference comes with the smallest input and the field that brings it out, those v2 lets through first. `negations` lists every `not` this concerns. Finding no difference is not a proof. Needs OPA 1.23. For pre-1.0 Rego use rego_migrate_v1 first.

- `source` (string): Policy text. Not with `paths`.
- `paths` (string[]): Policy and data files or folders, inside an allowed root. Not with `source`.
- `queries` (string[]): Rules to compare, such as data.app.allow. Default: those a changed `not` can reach and no other rule uses.
- `inputs` (any[]): Real inputs to start from. Without any, inputs are built from the rules.
- `write` (boolean): With `paths`: add the import to every file, if everything could be compared and no decision differs.

## Conftest: configuration files

### `conftest_test`

Check configuration files (Kubernetes manifests, Terraform plans, Helm output, Dockerfiles, any YAML/JSON/HCL/TOML/INI) against Rego policies with `conftest test`. Give the configuration as `files` or `inlineConfig`, and the policy as `policy` or `inlinePolicy` (neither: `./policy`). Returns failures, warnings and passes per file and namespace. `passed` means every config was read and every rule ran: where conftest itself would pass a run that checked nothing or not everything, it is false and `notChecked` says why. Policies run with network built-ins such as http.send, and may not read other files by name.

- `files` (string[]): Configuration files or folders to evaluate, inside an allowed root (OPA_MCP_ALLOWED_PATHS). Mutually exclusive with `inlineConfig`.
- `inlineConfig` (string): Configuration text to evaluate, e.g. a Kubernetes manifest. Read as YAML unless `inlineConfigParser` says otherwise. Mutually exclusive with `files`.
- `inlineConfigParser` ("codeowners" or "cue" or "cyclonedx" or "dockerfile" or "dotenv" or "edn" or "groovy" or "hcl1" or "hcl2" or "hocon" or "ignore" or "ini" or "json" or "jsonc" or "jsonnet" or "nginx" or "properties" or "spdx" or "textproto" or "toml" or "vcl" or "xml" or "yaml"): Format of `inlineConfig`. Defaults to yaml.
- `parser` ("codeowners" or "cue" or "cyclonedx" or "dockerfile" or "dotenv" or "edn" or "groovy" or "hcl1" or "hcl2" or "hocon" or "ignore" or "ini" or "json" or "jsonc" or "jsonnet" or "nginx" or "properties" or "spdx" or "textproto" or "toml" or "vcl" or "xml" or "yaml"): Format of all `files`, for names that do not give it (e.g. json for a `.tfstate`). By default conftest goes by each extension.
- `policy` (string or string[]): Folder or file with Rego policies, or several, inside an allowed root. Defaults to `./policy`. Mutually exclusive with `inlinePolicy`.
- `inlinePolicy` (string): Rego policy source, in `package main` or the package given as `namespace`. Mutually exclusive with `policy`.
- `namespace` (string): Rego package to test. Defaults to `main`; `allNamespaces: true` tests all of them.
- `allNamespaces` (boolean): Test the policies of every namespace. Overrides `namespace`.
- `data` (string[]): Folders or files of YAML and JSON data for the policies, inside an allowed root.
- `combine` (boolean): Evaluate all files together: `input` becomes an array of `{path, contents}`, which the policy has to iterate.
- `failOnWarn` (boolean): Return `passed: false` even when only warnings (no hard failures) are present.
- `ignore` (string): Regular expression; files whose path matches are left out.
- `strictBuiltinErrors` (boolean): A built-in error in a rule makes `passed` false. Default true; false ignores them, as conftest does.
- `capabilities` (string): OPA version (`v1.20.0`) or capabilities JSON file to restrict the policies to.
- `v0Compatible` (boolean): Read the policies as Rego v0, the syntax before OPA 1.0: rules without `if`, `deny[msg] { ... }`. conftest reads v1 by default and refuses such a policy.

### `conftest_verify`

Run the tests (`test_*` rules in `*_test.rego`) of a conftest policy folder with `conftest verify`, which loads policies as `conftest_test` does. For plain Rego tests use rego_test. NO_TESTS_FOUND when the folder holds none. Policies may not read files by name unless the operator allows it.

- `policy` (string or string[]): Folder with the Rego policies and their `*_test.rego` files, or several, inside an allowed root (OPA_MCP_ALLOWED_PATHS). Defaults to `./policy`.
- `namespace` (string): Package whose tests to run, e.g. `main_test`. Omit to run them all.
- `data` (string[]): Folders or files of YAML and JSON data for the policies, inside an allowed root.
- `strictBuiltinErrors` (boolean): A built-in error during a test makes `passed` false. Off by default.
- `capabilities` (string): OPA version (`v1.20.0`) or capabilities JSON file to restrict the policies to.
- `v0Compatible` (boolean): Read the policies as Rego v0, the syntax before OPA 1.0: rules without `if`, `deny[msg] { ... }`. conftest reads v1 by default and refuses such a policy.

### `conftest_pull`

Download Rego policies from an OCI registry or Git repository into a folder with `conftest pull`, replacing what the folder holds. Pulled policies are code that conftest_test then runs, with network built-ins: pull only from sources the user trusts.

_Can change or delete what is there._

- `url` (string, required): Source: `oci://registry/repo:tag`, `github.com/org/repo//path`, `git::https://example.com/repo//path`, or `https://example.com/policies.tar.gz//dir`. The part after `//` is the folder to keep; it may use * and [...], not ?. Sources on this machine and http(s) URLs ending in / are refused.
- `policy` (string): Folder to pull into, inside an allowed root. What it holds is replaced. Not an allowed root itself, a repository, a link, or a folder git or an agent runs. Default: `policy` in the folder the server was started in, when that is allowed.

### `conftest_push`

Publish a policy folder to an OCI registry with `conftest push`. The registry login has to exist already (`docker login`); this tool takes no credentials.

_Can change or delete what is there._

- `repository` (string, required): Where to publish, e.g. `ghcr.io/my-org/policies:latest`.
- `policy` (string): Folder to publish, inside an allowed root. Default: `policy` in the folder the server was started in, when that is allowed.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

## Look into a policy

### `rego_parse_ast`

Parse Rego text to its JSON AST with `opa parse`: package, imports, rules, expressions, terms. For reading the structure of a policy with a program; rego_describe_policy summarizes it.

_Read-only._

- `source` (string, required): Rego source.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_inspect`

Show what a bundle, policy folder or Rego file holds (`opa inspect`): packages and their files, the manifest, annotations, and the signature of a signed bundle.

_Read-only._

- `target` (string, required): Bundle archive (`.tar.gz`), folder, or Rego file. Inside an allowed root.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_capabilities`

List what an OPA version supports: built-in functions, future keywords, features and WASM ABI versions. Without `current`, `version` or `builtins` it lists the versions known. Whether a policy runs on a version: rego_check with `capabilities`.

_Read-only._

- `current` (boolean): The installed OPA. Not with `version`.
- `version` (string): An OPA version, e.g. "v1.4.0".
- `names_only` (boolean): Default true. `false` returns every full record, more than the default response cap (OPA_MCP_MAX_RESPONSE_BYTES) allows.
- `builtins` (string[]): Return the full record (type signature, documentation) of these built-ins, by exact name. Names not found come back in `missing`.

### `rego_deps`

List what a rule depends on, transitively (`opa deps`): in `base` the `input` and `data` documents it reads, in `virtual` the rules. For finding what a change in the shape of the data affects.

_Read-only._

- `paths` (string[], required): Policy and data files or folders. Inside an allowed root.
- `ref` (string, required): The rule or package, e.g. "data.example.allow".
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_check_schema`

Check that the `input` fields a policy reads exist in a JSON Schema, with the right type (`opa check --schema`). Returns `valid` and `errors` with file and line. Not seen by opa: fields read inside `every`, through a function argument, or with `object.get`. rego_infer_input_schema gives a schema to start from.

_Read-only._

- `source` (string): Policy text. Not with `paths`.
- `paths` (string[]): Policy files or folders. Inside an allowed root. Not with `source`.
- `inlineSchema` (object): JSON Schema (draft-07) of `input`, such as the `schema` from rego_infer_input_schema. Not with `schemaPath`.
- `schemaPath` (string): Schema file for `input`, or a folder of schemas for a policy whose `schemas:` annotations name files in it. Inside an allowed root.
- `strict` (boolean): Also fail on unused variables, deprecated built-ins and other strict-mode errors.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_infer_input_schema`

Work out which `input` fields one or more Rego policies read, without running them, and return them as `inputPaths` and as a JSON Schema (draft-07). Follows loop variables, `import input.x as y`, rules and functions of any file given, and `object.get`. A key the policy computes is left open, and a type is set only where the policy shows one. Use it to write test inputs, or as the schema for rego_check_schema.

_Read-only._

- `source` (string): Rego source. Not with `paths`.
- `paths` (string[]): Policy files or folders, searched for *.rego. Give the libraries a policy imports too: what they read counts.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_describe_policy`

Outline a Rego policy without running it: package, imports, and for each rule its kind (complete, set, object or function), where it is defined, its default and `else` branches, what it reads from `input` and `data`, and which rules it uses. A first step on a policy you have not seen; give a folder to see how its packages fit together.

_Read-only._

- `source` (string): Rego source. Not with `paths`.
- `paths` (string[]): Policy files or folders, searched for *.rego. Not with `source`.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_verify`

Prove, for every possible input, that a rule which only compares `input` fields with constants (`==`, `<`, startswith, contains, simple regexes) is always true, never true, or true for some input, or return an input that shows otherwise. Rules with `not`, loops, sets, `data` or functions come back `inconclusive`, as most real policies do; that says nothing about them. A rule that needs a field is not always true: the counterexample is an input without it.

_Read-only._

- `rule` (string, required): The rule, as "allow" or in full as "data.authz.allow".
- `kind` ("always_true" or "never_true" or "satisfiable", required): What to prove of the rule: true for every input, true for none, or true for at least one. A counterexample or a witness comes back as an input.
- `source` (string): Rego source. Not with `paths`.
- `paths` (string[]): Policy files or folders, searched for *.rego. Not with `source`.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_bench`

Time a Rego query against a policy and input with `opa bench`: iterations, nanoseconds and allocations per evaluation. Which expressions take the time: rego_eval with `profile: true`.

- `query` (string, required): Query to time; a rule with its full name: "data.example.allow".
- `paths` (string[]): Policy and data files or folders. Inside an allowed root.
- `ignore` (string[]): Names in `paths` to leave out, `*` allowed, e.g. ["testdata"].
- `bundle` (boolean): Load `paths` as bundles (`--bundle`): data only from data.json and data.yaml.
- `input` (any): Input document: a JSON value, not a file path. Integers above 2^53 arrive rounded unless it is sent as a JSON string.
- `inputPath` (string): JSON or YAML input file. Not with `input`.
- `count` (integer): Repeat the benchmark, a few seconds each. Default 1. All are in `runs`; the figures beside it are of the fastest.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

### `rego_compile_query`

Partially evaluate a query without a server (`opa eval --partial`): substitute what is known and return the rest. `outcome` is `never` (no input satisfies the query), `always`, or `conditional`, and then `residual` is what the unknowns must satisfy, as Rego. By default the whole `input` is unknown, and OPA does not use a value at or under an unknown, so an `input` is refused then; to substitute known fields, name only the unknown ones. SQL, UCAST or Lucene filters: opa_compile_query, which needs an OPA server.

- `query` (string, required): Query; a rule with its full name: "data.example.allow".
- `source` (string): Policy text. Not a file path.
- `paths` (string[]): Policy and data files or folders. Inside an allowed root.
- `ignore` (string[]): Names in `paths` to leave out, `*` allowed, e.g. ["testdata"].
- `bundle` (boolean): Load `paths` as bundles (`--bundle`): data only from data.json and data.yaml.
- `input` (any): Input document: a JSON value, not a file path. Integers above 2^53 arrive rounded unless it is sent as a JSON string.
- `inputPath` (string): JSON or YAML input file. Not with `input`.
- `unknowns` (string[]): References left unknown, e.g. ["input.region"]. Default ["input"].
- `strictBuiltinErrors` (boolean): Fail on a built-in error instead of leaving the rule undefined.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).
- `partial` (boolean): Always on here.
- `ast` (boolean): Also return the residual as AST, in `partial`.

### `rego_test_multiroot`

Run `opa test` once per policy root and add up the results, for a repository whose folders declare conflicting packages, where one `opa test .` fails. Give the roots in `roots`, or `scanDir` to find them: each folder that directly holds tests is run on its own, together with the policy its tests refer to when that lies above or beside it. In a scan, `allPassed` means every test below `scanDir` passed; `notRun` names folders that hold tests and were skipped (tool folders such as node_modules). Coverage is per root; `overallCoveragePct` is the mean.

- `roots` (object[]): The roots to test. Not with `scanDir`.
- `scanDir` (string): Folder to search for roots. Not with `roots`.
- `sharedPaths` (string[]): With `scanDir`: libraries loaded with every root and never treated as a root.
- `maxDepth` (integer): With `scanDir`: how deep to look. Default 10.
- `maxRoots` (integer): With `scanDir`: INVALID_INPUT when more roots than this are found. Default 50.
- `ignorePatterns` (string[]): File and folder names to leave out of every root, `*` allowed, e.g. ["testdata"].
- `verbose` (boolean): Return the whole trace of every failing test. Without it the first ten of a root get a shortened one.
- `coverage` (boolean): Add coverage per root. Each root runs twice; a root where a test fails gets none, and a `note`.
- `runPattern` (string): Run only tests whose full name, e.g. `data.authz_test.test_allow`, matches this regular expression.
- `threshold` (number): Minimum coverage percentage per root; one below it gets `thresholdMet: false` and COVERAGE_BELOW_THRESHOLD. Implies `coverage`.
- `varValues` (boolean): Same as `verbose`: traces carry the values of the variables they name.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).
- `strictBuiltinErrors` (boolean): Report a test as errored at its first built-in error (OPA 1.23+). Without it a call such as `to_number("ten")` leaves its rule undefined, so a must-deny test can pass for that reason alone.

### `rego_playground_share`

Publish a Rego policy as a GitHub Gist to share it or to report a problem that can be reproduced: secret, so readable by anyone who has the link, or listed with `public: true`. Returns `gistUrl` (the page) and `rawPolicyUrl` (the file, for `conftest pull <rawPolicyUrl>`; opa does not load a URL, so download it first). `query`, `input` and `data` go along in metadata.json. Every call creates a new Gist. Needs GITHUB_TOKEN with the "gist" scope in the environment of the server.

- `policy` (string, required): Rego source to share.
- `query` (string): Query to evaluate against the policy, e.g. "data.authz.allow".
- `input` (string): Input document as a JSON string.
- `data` (string): Data document as a JSON string.
- `description` (string): Title of the Gist.
- `public` (boolean): List the Gist on the account and let it be found by search. Off by default.

## Bundles

### `opa_bundle_build`

Build a bundle (`.tar.gz`) from policy and data paths with `opa build`, optionally optimized, signed or compiled to WASM. Returns what went in: `files`, `roots`, `revision`, `entrypoints`, `signed`. Files are named by their place under the folder that holds all the paths. OPA 1.23+ roots a bundle folder at the folder holding its `.manifest`, even a nested one, and leaves out files above it; `warnings` says so.

_Can change or delete what is there._

- `paths` (string[], required): Policy and data to include. Inside an allowed root.
- `output` (string, required): Archive to write, e.g. "dist/bundle.tar.gz". Inside an allowed root.
- `optimize` (0 or 1 or 2): 0 none, 1, 2 aggressive. Above 0 needs `entrypoints`.
- `revision` (string): Revision string for the manifest.
- `target` ("rego" or "wasm"): `rego` (default) or `wasm`, which needs `entrypoints`.
- `entrypoints` (string[]): Rules to keep callable, e.g. ["authz/allow"].
- `signingKey` (string): PEM private key file to sign with. Implies `bundle`.
- `signingAlg` (string): Signing algorithm. Default RS256.
- `claimsFile` (string): JSON file of extra claims to sign, such as {"scope": "..."}.
- `capabilities` (string): An OPA version such as "v1.4.0" the bundle must run on, or a capabilities file.
- `bundle` (boolean): Load `paths` as bundles (`--bundle`): a data file is placed by its folder, and `.manifest` is read. Implied by `signingKey` and `verificationKey`.
- `pruneUnused` (boolean): Leave out rules no entrypoint reaches.
- `ignore` (string[]): File and folder name patterns to skip, e.g. ["._", "__test.rego"].
- `v1Compatible` (boolean): `--v1-compatible`: v1 behaviour on an OPA older than 1.0.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).
- `verificationKey` (string): Public key (or HMAC secret) file to check a signed input bundle with. Implies `bundle`. A delta bundle cannot be signed: INVALID_BUNDLE, `details.reason` delta_bundle.
- `verificationKeyId` (string): Key ID for `verificationKey`. Default `default`.
- `scope` (string): With `verificationKey`: the `scope` the input bundle was signed with.

### `opa_bundle_sign`

Sign a bundle folder in place with `opa sign`: writes `.signatures.json` into it. For a signed archive use opa_bundle_build with `signingKey`. OPA 1.23+ names the files relative to the folder holding `.manifest`, so the folder can be renamed; earlier versions name them `<folder>/<file>`, so it must keep its name. Verify under an OPA on the same side of 1.23 as the one that signed.

_Can change or delete what is there._

- `bundle` (string, required): Bundle folder, not an archive. Inside an allowed root.
- `signingKey` (string, required): PEM private key (RSA or ECDSA), or a file holding the HMAC secret. Inside an allowed root.
- `signingAlg` (string): RS256 (default), RS384, RS512, or the same three of PS, ES and HS.
- `claimsFile` (string): JSON file of extra claims to sign, such as {"keyid": "...", "scope": "..."}.

### `opa_bundle_verify`

Check the signature of a signed bundle folder or `.tar.gz` with the public key. `verified: true` only when OPA loaded the bundle with its signature intact. A failure is INVALID_BUNDLE with `details.reason`: signature_invalid, scope_mismatch, file_modified, file_added, file_missing, file_unparseable, unsigned, signatures_malformed, delta_bundle (cannot be signed, so never verified), not_a_bundle, bundle_load_error or unknown. A key or algorithm OPA cannot use is INVALID_INPUT.

_Read-only._

- `bundle` (string, required): Signed bundle folder or archive. Inside an allowed root.
- `verificationKey` (string, required): PEM public key (RSA or ECDSA), or a file holding the HMAC secret. Inside an allowed root.
- `verificationKeyId` (string): Name to register the key under. Rarely needed: with one key OPA does not compare it with the signature's keyid.
- `signingAlg` (string): Algorithm the bundle was signed with, e.g. ES256. Default RS256.
- `scope` (string): The `scope` claim it was signed with, exactly; leave out if it had none.
- `v0Compatible` (boolean): Load the bundle as Rego v0; pre-1.0 policies otherwise fail after the signature was checked.

### `opa_exec`

Evaluate one decision for many input files with `opa exec`: one result per file, and per document of a multi-document YAML file (`all.yaml#2`), for a CI-style check of a folder of configurations against a policy. For inputs you hold as JSON use rego_eval with `inputs`. Pass the policy as `bundle` or as `dataPaths`. A file that cannot be evaluated, or leaves the decision undefined, has `error` in place of `result`. With `fail`, `failDefined` or `failNonEmpty` (one of them) the result carries `failed: true` when the condition is met, instead of an error.

- `inputPaths` (string[], required): Input files ending in .json, .yaml or .yml, or folders of them. Inside an allowed root.
- `decision` (string, required): Decision to evaluate, e.g. "authz/allow". `data.authz.allow` is accepted and converted.
- `bundle` (string): Bundle folder or `.tar.gz`: only `.rego` files and data.json, data.yaml or data.yml are read. Not with `dataPaths`.
- `dataPaths` (string[]): Policy and data files or folders, loaded as `opa eval --data` does: every JSON and YAML file in a folder is data and must parse. A `.tar.gz` inside a folder is skipped, and named in `warnings`. Bundles and plain paths cannot be mixed. Not with `bundle`.
- `fail` (boolean): `failed: true` when any decision is undefined or errors.
- `failDefined` (boolean): `failed: true` when any decision is defined or errors, for a decision that means a violation.
- `failNonEmpty` (boolean): `failed: true` when any result is non-empty or errors.
- `timeout` (string): Evaluation limit as a Go duration, e.g. "30s"; the server's own limit (OPA_MCP_TIMEOUT_MS) still applies.
- `v1Compatible` (boolean): `--v1-compatible`: v1 behaviour on an OPA older than 1.0.
- `v0Compatible` (boolean): Read pre-1.0 Rego (`deny[msg] { ... }`, rules without `if`), which OPA 1.x otherwise refuses (`--v0-compatible`).

## A running OPA server

### `opa_query_decision`

Ask the running OPA server for a decision: the value of a rule for an input. `defined: false` means the rule had no value, which is neither false nor allow; `reason` says where the path stops existing, if the server lists its policies. For a policy that is not on a server, use rego_eval.

_Read-only._

- `path` (string): Rule to evaluate, e.g. "rbac.allow", "rbac/allow" or "data.rbac.allow".
- `segments` (string[]): The path as literal keys, for a key that holds a dot or a slash: ["labels", "app.kubernetes.io/name"]. In place of `path`.
- `input` (any): Input document (JSON value).
- `explain` ("notes" or "fails" or "full" or "debug"): Add the trace as readable lines. For an undefined decision OPA sends one only with `full`.
- `metrics` (boolean): Add OPA timers and counters.
- `strictBuiltinErrors` (boolean): Fail on a built-in error, which otherwise leaves its rule without a value.
- `provenance` (boolean): Add the OPA version and the revision of each bundle that decided.
- `ruleLabels` (boolean): Add the `labels` annotations of the rules that fired (OPA 1.21+).

### `opa_compile_query`

Partially evaluate on a running OPA server, or turn a filter rule into a query for a database. With `target` and `path`: a SQL WHERE clause, a UCAST tree (Prisma, LINQ, your own code) or a Lucene query. "" (SQL), {} (UCAST) or _:_ (Lucene) means every row matches; `matchesNothing` means none does. What the target cannot express is EVAL_ERROR with `details.errors`; a server too old for it is OPA_VERSION_UNSUPPORTED (1.9, Lucene 1.23). With `query`: what remains of it, where {} means never true and an empty query always. The policy must be on the server; without one use rego_compile_query (no SQL).

_Read-only._

- `query` (string): Query to partially evaluate, e.g. "data.rbac.allow == true". Not with `target`.
- `input` (any): The known part of the input. A value at or under an unknown is not used, so with the default `unknowns` of a query an input is refused.
- `unknowns` (string[]): References left unknown, e.g. ["input.region"]. Default ["input"] for a query; with `target` only what the policy declares, e.g. ["input.fruits"] for the table searched.
- `target` ("sql.postgresql" or "sql.mysql" or "sql.sqlserver" or "sql.sqlite" or "ucast.all" or "ucast.minimal" or "ucast.prisma" or "ucast.linq" or "lucene.solr" or "multitarget"): Kind of data filter to return. `multitarget` returns one per entry of `dialects`.
- `path` (string or string[]): With `target`: the filter rule, e.g. "filters.include", or its segments.
- `dialects` (("sql+postgresql" or "sql+mysql" or "sql+sqlserver" or "sql+sqlite" or "ucast+all" or "ucast+minimal" or "ucast+prisma" or "ucast+linq")[]): With `multitarget`: the filters to return.
- `tableMappings` (object): With SQL: table and column names per dialect, e.g. {"postgresql": {"fruits": {"$self": "f", "colour": "col"}}}.
- `maskRule` (string): With `target`: the rule giving column masks, e.g. "data.filters.masks". Overrides the `mask_rule` annotation.

### `opa_list_policies`

List the ids of the policies on the running OPA server. OPA 1.23.3 and later leave out those in protected packages (`system` and below by default).

_Read-only._

- `includeSource` (boolean): Add the source of each. For one policy, use opa_get_policy.
- `includeAst` (boolean): Add the parsed AST of each, about forty times the size of its source.

### `opa_get_policy`

Get the Rego source of one policy on the running OPA server. A policy too large to return whole is cut at the end, and `lines` says which lines came and how many there are.

_Read-only._

- `id` (string, required): Policy id, as opa_list_policies gives it.
- `includeAst` (boolean): Add the parsed AST, about forty times the size of the source.
- `startLine` (integer): First line to return.
- `endLine` (integer): Last line to return.

### `opa_put_policy`

Upload a Rego policy to the running OPA server under an id; `replaced` says whether one was there. One that does not compile is INVALID_REGO with OPA's errors, and nothing is stored. Policies that configure the server itself (package `system`, or that of its authorization decision) need `allowSystemPackage`; OPA 1.23.3 and later refuse them through the API by default.

_Can change or delete what is there._

- `id` (string, required): Policy id to create or replace, e.g. "rbac".
- `source` (string, required): Rego source, not a file path.
- `allowSystemPackage` (boolean): Upload or replace a policy that decides who may call the API, such as system.authz. Changing it can lock every client out or let every request through.

### `opa_delete_policy`

Delete a policy from the running OPA server by id. One that configures the server itself (package `system`, or that of its authorization decision) needs `allowSystemPackage`: without its authorization policy, a server started with --authorization refuses every request.

_Can change or delete what is there._

- `id` (string, required): Policy id to delete.
- `allowSystemPackage` (boolean): Delete a policy that decides who may call the API, such as system.authz.

### `opa_get_data`

Read a document from the running OPA server's `data`: stored JSON, or what the rules there give without an input (with one: opa_query_decision). `defined: false` means nothing is there, and `reason` says how far the path goes. The path "data" lists the top-level names.

_Read-only._

- `path` (string): e.g. "users.alice", "users/alice" or hosts["example.com"]. Once it holds a slash, only slashes separate keys.
- `segments` (string[]): The path as literal keys, for a key that holds a dot or a slash: ["labels", "app.kubernetes.io/name"]. In place of `path`.

### `opa_put_data`

Write or replace the value at a data path on the running OPA server, creating missing parents. At an index of an array it replaces that element; to append or insert, use opa_patch_data.

_Can change or delete what is there._

- `value` (any, required): JSON value to store at this path.
- `path` (string): e.g. "users.alice", "users/alice" or hosts["example.com"]. Once it holds a slash, only slashes separate keys.
- `segments` (string[]): The path as literal keys, for a key that holds a dot or a slash: ["labels", "app.kubernetes.io/name"]. In place of `path`.
- `allowSystemData` (boolean): Allow a write under `system` or the package of the server's authorization policy, which decides who may call the API. Off by default.

### `opa_patch_data`

Apply JSON Patch operations (RFC 6902) to a document on the running OPA server, all or none. Each operation path starts below `path`; with neither `path` nor `segments` it starts at the root, which is how several top-level documents change at once. `add` at an array index inserts, and "/-" appends.

_Can change or delete what is there._

- `operations` (object[], required): e.g. [{"op": "add", "path": "/roles/-", "value": "admin"}].
- `path` (string): e.g. "users.alice", "users/alice" or hosts["example.com"]. Once it holds a slash, only slashes separate keys.
- `segments` (string[]): The path as literal keys, for a key that holds a dot or a slash: ["labels", "app.kubernetes.io/name"]. In place of `path`.
- `allowSystemData` (boolean): Allow a write under `system` or the package of the server's authorization policy, which decides who may call the API. Off by default.

### `opa_delete_data`

Remove the document at a data path from the running OPA server. DATA_NOT_FOUND when there is none. The root cannot be deleted.

_Can change or delete what is there._

- `path` (string): e.g. "users.alice", "users/alice" or hosts["example.com"]. Once it holds a slash, only slashes separate keys.
- `segments` (string[]): The path as literal keys, for a key that holds a dot or a slash: ["labels", "app.kubernetes.io/name"]. In place of `path`.
- `allowSystemData` (boolean): Allow a write under `system` or the package of the server's authorization policy, which decides who may call the API. Off by default.

### `opa_health`

Check that the running OPA server is up (`/health`). `healthy: false` comes with OPA's reason; OPA_UNREACHABLE means nothing answered, and OPA_URL_INVALID that what answered is not OPA.

_Read-only._

- `bundles` (boolean): Require every bundle to be active as well.
- `plugins` (boolean): Require every plugin to be ready as well.

### `opa_status`

What the running OPA server is doing: the state of its plugins, and for each bundle the active revision, last activation and any error. That comes from OPA's Status API, which works when the status plugin is configured. `status` holds the configuration, as opa_config does.

_Read-only._

### `opa_config`

The configuration of the running OPA server (`GET /v1/config`), with its version under `labels`. OPA leaves out credentials; the values of service headers are redacted here, since API keys are often put there.

_Read-only._

## This server

### `mcp_server_info`

Which opa-mcp, OPA, Regal and Conftest versions are in use, which folders file tools may use (`allowedPaths`) and where that list comes from, whether the anonymous usage report is on, and `notices` about this installation: an update, an opa with security advisories, a missing binary, file tools that are off.

_Read-only._
