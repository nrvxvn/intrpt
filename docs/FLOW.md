# How intrpt works

Full step-by-step view of `intrpt scan <reference>` (= `fetch` → `audit` → `poc`). For the command/flag reference see `USAGE.md`; for the short version see the root `README.md`.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"background": "#000000", "primaryColor": "#000000", "primaryTextColor": "#ffffff", "primaryBorderColor": "#ffffff", "lineColor": "#ffffff", "secondaryColor": "#000000", "tertiaryColor": "#000000", "clusterBkg": "#000000", "clusterBorder": "#ffffff", "fontFamily": "ui-sans-serif, system-ui", "edgeLabelBackground": "#000000"}, "flowchart": {"curve": "linear", "htmlLabels": true}}}%%
flowchart TD
    A["intrpt scan &lt;reference&gt;"] --> B["fetch<br/>download/copy code + deps<br/>check it compiles"]
    B -->|compiles| C0["audit"]
    B -->|fails| X1(["stop — no LLM cost spent"])

    subgraph C0["audit — the model plans and attacks"]
        direction TB
        C1["model reads README, docs,<br/>contracts + checklist of<br/>known vulnerability classes"] --> C2["writes attack hypotheses<br/>→ audit/hypotheses.json"]
        C2 --> C3["for each hypothesis, up to<br/>--attempts answers (read / test / done)"]
        C3 --> C4{"intrpt runs the<br/>test in the sandbox"}
        C4 -->|passes| C5["rerun on a second<br/>clean copy"]
        C4 -->|fails / runs out of turns| C6(["no_hit / error / unconfirmed"])
        C5 -->|still breaks it| C7["triage by impact rule"]
        C5 -->|flaky| C6
        C7 --> C8(["candidate"])
        C7 --> C9(["dismissed<br/>(passed, but not a real bug)"])
    end

    C8 --> D0["poc"]
    C9 --> E1{"0 candidates"}
    C6 --> E1

    E1 -->|edit hypotheses.json<br/>by hand, rerun| C0
    E1 -->|"--replan"| RP["new plan, told which root<br/>causes were already tried<br/>(hypotheses.previous.json kept)"]
    C8 -.->|"--replan for new hypotheses<br/>(run poc first)"| RP
    RP --> C0

    subgraph D0["poc — verify independently"]
        direction TB
        D1["rerun candidate<br/>on a clean copy"] --> D2["check upstream HEAD<br/>(GitHub targets)"]
        D2 --> D3["measure value flows<br/>(EVM only)"]
        D3 --> D4{"--validate?"}
        D4 -->|no| D5(["report draft<br/>(still candidate)"])
        D4 -->|yes| D6["2nd model sees only the<br/>hypothesis + broken condition,<br/>writes its OWN attack"]
        D6 -->|passes too| D7["judge model confirms<br/>it demonstrates real harm"]
        D7 --> D8(["VERIFIED<br/>(report + 2nd proof)"])
        D6 -->|fails| D5
        D7 -->|rejected| D5
    end

    classDef flat fill:#000000,stroke:#ffffff,stroke-width:1.5px,color:#ffffff,rx:0,ry:0
    classDef outcome fill:#000000,stroke:#ff2fe0,stroke-width:2px,color:#ffffff,rx:0,ry:0
    class A,B,C1,C2,C3,C4,C5,C7,D1,D2,D3,D4,D6,D7,E1,RP flat
    class X1,C8,C9,C6,D5,D8 outcome
```

## Reading the loop back in

`--replan` is the knob for going deeper once the straightforward hypotheses are exhausted: it throws away the current `hypotheses.json` (kept as `hypotheses.previous.json`, never silently lost), and tells the model, by id and description, which root causes it already tried — so the next plan explores new attack paths instead of proposing the same ones again. Editing `hypotheses.json` by hand and rerunning without `--replan` is the other direction: same plan, another attempt (useful after a transient/compile error, a model switch, or a `--attempts` increase), no new LLM planning cost.

A **candidate** is not certainty, and **verified** isn't either — it means two independent attempts and a judge model agreed, nothing more. Read the code yourself before acting on a result.
