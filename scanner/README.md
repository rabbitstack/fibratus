# scanner

`fibratus-scanner` runs the YARA scans of the [Fibratus](https://www.fibratus.io) sensor in a process of its own. The sensor decides what to scan and what a match means. The scanner only tells which rules match. If hostile content crashes it, or somebody takes it over, the sensor goes on and starts it again.

The program can't be used on its own. The sensor starts it with a pipe for the requests as standard input and another one for the responses as standard output. It ends when the first one closes. The messages are defined in [`api/scanner/v1/scanner.proto`](../api/scanner/v1/scanner.proto).

It is written in Rust, on top of [YARA-X](https://virustotal.github.io/yara-x/), and supports Windows x64.

## How it works

1. The sensor sends its protocol version and the limits.
2. It sends the content of all rule files. The scanner compiles them and reports the errors. Rules with errors are left out, and the others are used. If no rule compiles, the previous ones stay.
3. It sends one scan after the other. A target is a process, an open file or the bytes themselves.

The sensor starts the scanner in a sandbox without access to files, processes, the registry and the network. So the scanner never opens anything. It gets handles that the sensor duplicated into it, and closes them after the scan.

### Processes

YARA-X doesn't scan processes. The scanner reads the memory in blocks of 4 MB and passes them to the block scanner of YARA-X. Blocks without a gap in between overlap by 4 KB, so strings at their edges are found.

Some parts of the rule language need the whole content and are undefined for processes: `filesize`, functions such as `uint16()`, and modules such as `pe` or `hash`. Rules for processes have to rely on strings.

### Limits

| What | Limit |
|---|---|
| Rules in one request | 72 MB with everything around them |
| File size | Set by the sensor |
| Response | Set by the sensor. Strings are left out first, then metadata, then rules |
| Strings per rule | 32, and 8 per identifier |
| Bytes per string | 256 |

YARA-X interprets the conditions of the rules (feature `pulley`) instead of generating machine code. This way the sandbox can forbid generated code. It makes no difference for most rules, but loops over a whole file are about ten times slower.

## Building and testing

Needs Rust 1.95 and the build tools of Visual Studio. Run `./make.bat` in this directory to list all commands.

```
./make.bat release    # target\release\fibratus-scanner.exe
./make.bat test
./make.bat ci         # everything that CI checks
```
