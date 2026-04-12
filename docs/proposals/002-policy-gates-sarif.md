# Proposal-002 — Policy Gates + SARIF Output

| | |
|---|---|
| **Status** | Proposed |
| **Priority** | High |
| **Estimated effort** | S (3–5 days) |

---

## Problema

Hoy `dockerpulse scan` nunca devuelve exit code 1 aunque detecte CVEs críticos.
La acción de GitHub Action para `fail-on` llama directamente a `trivy image --exit-code 1`,
ignorando completamente los filtros de DockerPulse (`--severity`, `--fix-only`, severidades
configuradas en TOML).

Dos consecuencias:

1. **Policy inconsistente**: puedes configurar `severity = "critical,high"` en tu TOML y
   `fix-only = true`, pero el gate de CI aplica criterios distintos (trivy raw sin filtros).
2. **Sin integración nativa con GitHub Code Scanning**: no hay `--format sarif` que produzca
   un informe compatible con el panel de seguridad de GitHub.

---

## Solución propuesta

### 1. `--fail-on` en `dockerpulse scan`

```bash
dockerpulse scan nginx:latest --severity critical,high --fix-only --fail-on critical
# exit 0 si no hay CVEs críticos con fix disponible
# exit 1 si hay ≥ 1 CVE crítico con fix disponible
```

**Reglas:**
- `--fail-on` acepta uno o más niveles: `critical`, `high`, `medium`, `low`.
- Se evalúa **después** de aplicar `--severity` y `--fix-only`, sobre el conjunto ya filtrado.
- Si no hay CVEs que cumplan el umbral → `exit 0`.
- Si hay ≥ 1 → `exit 1` + mensaje de error en stderr.
- La tabla Rich se imprime igualmente (no silencia la salida).

### 2. `--format sarif` en `dockerpulse scan`

```bash
dockerpulse scan nginx:latest --format sarif --output report.sarif
```

Produce un fichero SARIF 2.1.0 compatible con:
- `github/codeql-action/upload-sarif`
- Cualquier visor SARIF (VS Code extensión, SARIF Multitool)

Cada vulnerabilidad se mapea a una `result` con:
- `ruleId` → CVE ID
- `level` → `error` (CRITICAL/HIGH) | `warning` (MEDIUM) | `note` (LOW)
- `message` → `{package} {version} → fix: {fixed_in}`
- `locations[].physicalLocation.artifactLocation.uri` → nombre de la imagen

### 3. Actualizar la GitHub Action

Añadir `fail-on` y `format` como inputs. Reemplazar el step `trivy image --exit-code 1`
por `dockerpulse scan --fail-on $DP_FAIL_ON`, de forma que usen el mismo pipeline de filtros.

---

## Pasos de implementación

### Paso 1 — Añadir `fail_on` al schema y al CLI

**Fichero**: `src/cli/main.py`

```python
# En la función scan():
fail_on: Annotated[
    str | None,
    typer.Option("--fail-on", help="Exit 1 if CVEs of this severity exist. E.g: critical,high"),
] = None,
format_: Annotated[
    str,
    typer.Option("--format", help="Output format: table | sarif"),
] = "table",
output_file: Annotated[
    Path | None,
    typer.Option("--output-file", help="Write output to file (for sarif)"),
] = None,
```

### Paso 2 — Implementar `filter_by_threshold()`

**Fichero**: `src/core/filter.py`

```python
_SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

def meets_threshold(vuln: Vulnerability, threshold: str) -> bool:
    """True si el nivel del vuln >= threshold."""
    levels = [s.strip().upper() for s in threshold.split(",")]
    return any(
        _SEVERITY_ORDER.index(vuln.severity.upper()) >= _SEVERITY_ORDER.index(lvl)
        for lvl in levels
        if lvl in _SEVERITY_ORDER
    )

def filter_by_threshold(vulns: list[Vulnerability], threshold: str) -> list[Vulnerability]:
    return [v for v in vulns if meets_threshold(v, threshold)]
```

### Paso 3 — Implementar el serializer SARIF

**Fichero nuevo**: `src/utils/sarif.py`

```python
"""SARIF 2.1.0 serializer for DockerPulse scan results."""
import json
from datetime import datetime, timezone
from src.schema.vulnerability import ScanResult, Vulnerability

_SEVERITY_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}

def to_sarif(scan_result: ScanResult) -> dict:
    rules = []
    results = []
    seen_rules: set[str] = set()

    for vuln in scan_result.vulnerabilities:
        if vuln.id not in seen_rules:
            rules.append({
                "id": vuln.id,
                "name": vuln.id,
                "shortDescription": {"text": f"{vuln.package} — {vuln.severity.upper()}"},
                "helpUri": f"https://nvd.nist.gov/vuln/detail/{vuln.id}",
                "properties": {"severity": vuln.severity.upper()},
            })
            seen_rules.add(vuln.id)

        results.append({
            "ruleId": vuln.id,
            "level": _SEVERITY_LEVEL.get(vuln.severity.upper(), "note"),
            "message": {
                "text": (
                    f"{vuln.package} {vuln.current_version} "
                    f"→ fix: {vuln.fixed_in or 'N/A'} | {vuln.description}"
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": scan_result.target,
                        "uriBaseId": "DOCKER_IMAGE",
                    }
                }
            }],
        })

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "DockerPulse",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/erasmo-dominguez-stuff/docker-pulse",
                    "rules": rules,
                }
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.now(timezone.utc).isoformat(),
            }],
        }],
    }

def sarif_to_str(scan_result: ScanResult) -> str:
    return json.dumps(to_sarif(scan_result), indent=2)
```

### Paso 4 — Integrar en `scan()` del CLI

En `src/cli/main.py`, después de hacer el scan y filtrar:

```python
# ── SARIF output ─────────────────────────────────────────────────────────────
if format_ == "sarif":
    from src.utils.sarif import sarif_to_str
    sarif_str = sarif_to_str(result)
    if output_file:
        output_file.write_text(sarif_str)
        console.print(f"[dim]SARIF written to {output_file}[/dim]")
    else:
        print(sarif_str)

# ── fail-on gate ──────────────────────────────────────────────────────────────
if fail_on:
    from src.core.filter import filter_by_threshold
    failing = filter_by_threshold(filtered_vulns, fail_on)
    if failing:
        console.print(
            f"[bold red]Policy gate failed:[/] {len(failing)} CVE(s) meet "
            f"the --fail-on threshold ({fail_on.upper()}).",
            file=stderr,
        )
        raise typer.Exit(1)
```

### Paso 5 — Actualizar la GitHub Action

**Fichero**: `.github/actions/dockerpulse/action.yml`

Añadir inputs:

```yaml
fail-on:
  description: >
    Exit 1 if CVEs of this severity (or higher) are found after applying
    DockerPulse filters. Example: critical  or  critical,high
  required: false
  default: ''

format:
  description: 'scan output format: table | sarif'
  required: false
  default: 'table'

output-file:
  description: 'Write scan output to this file (useful for SARIF upload)'
  required: false
  default: ''
```

Reemplazar el step `Enforce severity threshold` por:

```yaml
- name: Run DockerPulse
  id: run
  shell: bash
  env:
    ...
    DP_FAIL_ON: ${{ inputs.fail-on }}
    DP_FORMAT:  ${{ inputs.format }}
    DP_OUTPUT_FILE: ${{ inputs.output-file }}
  run: |
    CMD_ARGS=("$DP_IMAGE")
    [[ -n "$DP_SEVERITY"    ]] && CMD_ARGS+=(--severity "$DP_SEVERITY")
    [[ -n "$DP_FAIL_ON"     ]] && CMD_ARGS+=(--fail-on  "$DP_FAIL_ON")
    [[ -n "$DP_FORMAT"      ]] && CMD_ARGS+=(--format   "$DP_FORMAT")
    [[ -n "$DP_OUTPUT_FILE" ]] && CMD_ARGS+=(--output-file "$DP_OUTPUT_FILE")
    dockerpulse scan "${CMD_ARGS[@]}"
```

Eliminar el step `Enforce severity threshold` (ya no hace falta).

Añadir output:

```yaml
outputs:
  sarif-file:
    description: 'Path to the generated SARIF file (if format=sarif and output-file set)'
    value: ${{ steps.run.outputs.sarif-file }}
```

### Paso 6 — Tests

**Fichero**: `tests/unit/test_filter.py` (nuevo) o expandir el existente.

```python
# test meets_threshold
def test_meets_threshold_exact():
    vuln = make_vuln(severity="HIGH")
    assert meets_threshold(vuln, "high") is True

def test_meets_threshold_above():
    vuln = make_vuln(severity="CRITICAL")
    assert meets_threshold(vuln, "high") is True  # CRITICAL >= HIGH

def test_meets_threshold_below():
    vuln = make_vuln(severity="LOW")
    assert meets_threshold(vuln, "high") is False

# test SARIF serializer
def test_sarif_structure(scan_result_fixture):
    sarif = to_sarif(scan_result_fixture)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert sarif["runs"][0]["results"]

# test exit code
def test_scan_exits_1_on_fail_on(runner, mock_scan_critical):
    result = runner.invoke(app, ["scan", "nginx:latest", "--fail-on", "critical"])
    assert result.exit_code == 1
```

### Paso 7 — Documentación

1. Actualizar `docs/cli.md` → añadir `--fail-on` y `--format` a la tabla del comando `scan`.
2. Actualizar `.github/actions/dockerpulse/README.md` → ejemplo de workflow con SARIF upload:

```yaml
- uses: erasmo-dominguez-stuff/docker-pulse/.github/actions/dockerpulse@main
  with:
    image: my-app:latest
    command: scan
    severity: critical,high
    fix-only: true
    fail-on: critical
    format: sarif
    output-file: results.sarif

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

---

## Estructura de ficheros afectados

```
src/
  cli/main.py                    ← añadir --fail-on, --format, --output-file a scan()
  core/filter.py                 ← añadir meets_threshold(), filter_by_threshold()
  utils/sarif.py                 ← nuevo: serializer SARIF 2.1.0
.github/
  actions/dockerpulse/
    action.yml                   ← inputs fail-on, format, output-file; eliminar step trivy
    README.md                    ← ejemplo con upload-sarif
docs/
  cli.md                         ← documentar nuevas flags
tests/
  unit/test_filter.py            ← tests de threshold + SARIF
```

---

## Criterios de aceptación

- [ ] `dockerpulse scan nginx:latest --fail-on critical` retorna exit 0 si no hay críticos.
- [ ] `dockerpulse scan nginx:latest --fail-on critical` retorna exit 1 si hay críticos.
- [ ] `--fail-on` respeta `--fix-only` (solo falla si hay fix disponible y cumple umbral).
- [ ] `--format sarif` produce SARIF 2.1.0 válido (verificable con `sarif-tools` o VS Code).
- [ ] `--format sarif --output-file report.sarif` escribe el fichero sin output en stdout.
- [ ] La GitHub Action con `fail-on` usa el pipeline DockerPulse (no `trivy --exit-code`).
- [ ] `make ci` pasa con ≥ 170 tests.
