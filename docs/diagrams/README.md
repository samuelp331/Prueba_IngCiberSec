# Diagramas de arquitectura de seguridad

| Archivo | Vista |
|---|---|
| [`security-architecture.mmd`](security-architecture.mmd) · [PNG](security-architecture.png) | Arquitectura objetivo con controles por capa: CI/CD, red, VPC, IAM, datos y detección. Verde = implementado en el repositorio; ámbar discontinuo = propuesto (P1/P2/P3 del E04). |
| [`actual-vs-objetivo.mmd`](actual-vs-objetivo.mmd) · [PNG](actual-vs-objetivo.png) | Gaps del breach según el RCA (`detection-ir/IR_REPORT.md` §6.3) frente al estado objetivo. |

## Regenerar los PNG

Con Node.js y un Chrome instalado (sin descargar Chromium):

```bash
echo '{"executablePath":"/ruta/a/chrome"}' > pptr.json
PUPPETEER_SKIP_DOWNLOAD=1 npx -y @mermaid-js/mermaid-cli@11.12.0 -p pptr.json \
  -i docs/diagrams/security-architecture.mmd -o docs/diagrams/security-architecture.png -b white -s 2
```

Sin herramientas locales, cualquiera de los `.mmd` se puede pegar en <https://mermaid.live>
y exportarse como PNG.
