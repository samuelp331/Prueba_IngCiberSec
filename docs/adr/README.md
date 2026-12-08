# Architecture Decision Records

Plantilla: **Contexto · Decisión · Alternativas consideradas · Consecuencias · Estado**.

| ADR | Decisión | Entregable | Estado |
|---|---|---|---|
| [ADR-0001](ADR-0001-stack-app-vulnerable.md) | App VAPT propia en Flask con flag `SECURE_MODE` | 02 | Aceptado |
| [ADR-0002](ADR-0002-quality-gates-umbrales-cvss.md) | Quality gates y umbrales CVSS por stage | 01 | Aceptado |
| [ADR-0003](ADR-0003-diseno-security-baseline.md) | CMK por servicio, VPC de 3 capas y SG encadenados | 03 | Aceptado |
| [ADR-0004](ADR-0004-waf-count-vs-block.md) | WAF en BLOCK con un único override COUNT | 03 | Aceptado |
| [ADR-0005](ADR-0005-deteccion-sigma-guardduty.md) | Sigma + GuardDuty Threat Intel Set, ATT&CK fijado | 04 | Aceptado |
| [ADR-0006](ADR-0006-break-glass.md) | Break-glass solo de tiempo, con 2 owners, Issue y registro | 01 | Aceptado (demo pendiente) |
| [ADR-0007](ADR-0007-monorepo-pipeline-unico.md) | Monorepo con pipeline único e inventario de jobs fijo | 01–05 | Aceptado |
