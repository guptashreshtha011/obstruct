# Support matrix

| Target | Recognition | Static release scan | Transform / functional qualification |
| --- | --- | --- | --- |
| Node JS / TypeScript-generated JS | extension hint | text rules | Terser; limited owned Node tests |
| Browser, React, Vue, Angular, Next, Vite, Express, Electron | JS extension hint only | generic text rules | framework compatibility NOT RUN |
| Python source | extension hint | generic text rules | unsupported |
| Python bytecode, wheels, packaged apps | ZIP header / extension where applicable | archive contents unsupported; incomplete | unsupported |
| Java/Kotlin JVM class/JAR | ambiguous class magic stays unknown; ZIP header for JAR | archive contents unsupported; incomplete | unsupported |
| C/C++/Rust/Go binaries, PE/ELF/Mach-O | selected headers only | ELF/PE header fields only; incomplete. Mach-O unsupported | unsupported |
| C#/.NET | PE header only; assembly identity unknown | unsupported; incomplete | unsupported |
| Tauri | selected native headers only | unsupported; incomplete | unsupported |

Recognition does not establish a safe or valid format. No compiler or toolchain integration is implemented.
