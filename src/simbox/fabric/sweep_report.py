"""Portable offline HTML for visual and accessibility sweeps."""

from __future__ import annotations

import base64
import errno
import html
import stat
from dataclasses import dataclass
from pathlib import Path

from simbox.core.fs import MAX_PNG_FILE_BYTES, atomic_write_text, read_bounded_regular_bytes
from simbox.errors import FabricError
from simbox.fabric.models import SimboxProjectSpec
from simbox.fabric.protocol import validate_driver_path
from simbox.fabric.simtrace import redact_sensitive_text
from simbox.fabric.sweep import (
    A11yAuditReport,
    SweepCellResult,
    SweepPlan,
    SweepReport,
    classify_sweep,
    expand_sweep_matrix,
)

_DEFAULT_BUDGET = 8 * 1024 * 1024
_STYLE = """
:root { color-scheme: light dark; --paper:#fff; --ink:#19293b; --edge:#ced7e1;
        --back:#f3f6fa; --pass:#096844; --fail:#aa2338; --skip:#895000 }
@media (prefers-color-scheme: dark) {
  :root { --paper:#192333; --ink:#e3eaf4; --edge:#39495c; --back:#101722;
          --pass:#77e3b3; --fail:#ff94a4; --skip:#ffd18a }
}
body { margin: auto; padding:clamp(1rem,4vw,3rem); max-width:90rem; background:var(--back);
       color:var(--ink); font:1rem/1.5 system-ui,sans-serif; overflow-wrap:anywhere }
main,.images { display:grid; gap:1rem;
               grid-template-columns:repeat(auto-fit,minmax(min(100%,26rem),1fr)) }
article,header { padding:1.25rem; border:1px solid var(--edge); border-radius:1rem;
                 background:var(--paper) }
header { margin-bottom:1rem }
h1,h2,p { margin:0 0 .65rem }
h2 { font-size:1.1rem }
b { display:inline-block; padding:.1rem .55rem; border:1px solid; border-radius:1rem }
.pass { color:var(--pass) } .fail { color:var(--fail) } .skip { color:var(--skip) }
.images { grid-template-columns:repeat(auto-fit,minmax(min(100%,7rem),1fr)) }
figure { margin:0; text-align:center; font-size:.875rem }
img { display:block; width:100%; height:16rem; object-fit:contain }
summary { cursor:pointer }
"""


def _text(value: object) -> str:
    clean = redact_sensitive_text(str(value)).encode("utf-8", "replace").decode()
    return html.escape(clean, quote=True)


def _warnings(messages: tuple[str, ...]) -> str:
    return "".join(f'<p class="skip">Warning · {_text(item)}</p>' for item in messages)


@dataclass
class _Images:
    remaining: int

    def figure(self, label: str, png: bytes | None, path: str | None = None) -> str:
        if png is None and path is None:
            return ""
        omitted = "Image omitted (size limit)"
        if png is None and path is not None:
            try:
                png = read_bounded_regular_bytes(
                    Path(path), min(self.remaining, MAX_PNG_FILE_BYTES)
                )
            except (OSError, ValueError) as exc:
                if not isinstance(exc, OSError) or exc.errno != errno.EFBIG:
                    omitted = "Image unavailable"
        content = omitted
        if png is not None and len(png) <= self.remaining:
            if png.startswith(b"\x89PNG\r\n\x1a\n"):
                self.remaining -= len(png)
                encoded = base64.b64encode(png).decode("ascii")
                content = f'<img alt="{_text(label)}" src="data:image/png;base64,{encoded}">'
            else:
                content = "Image omitted (invalid PNG)"
        return f"<figure>{content}<figcaption>{_text(label)}</figcaption></figure>"


def _audit(audit: A11yAuditReport | None) -> str:
    if audit is None:
        return "<p>Accessibility · Not audited</p>"
    status = ("PASS" if audit.passed else "FAIL") if audit.supported else "SKIP"
    findings = []
    for issue in audit.violations:
        fields = (
            issue.severity,
            issue.kind,
            issue.role,
            issue.element_id,
            issue.label,
            issue.detail,
        )
        findings.append("<li>" + " · ".join(_text(item) for item in fields if item) + "</li>")
    findings.extend(
        f"<li>Missing label · {_text(item)}</li>" for item in audit.missing_baseline_labels
    )
    count = len(audit.violations)
    noun = "issue" if count == 1 else "issues"
    return (
        f"<details><summary>Accessibility · {status} · {count} {noun}</summary>"
        f"<p>{_text(audit.detail)}</p>{_warnings(audit.warnings)}"
        f"<ul>{''.join(findings)}</ul></details>"
    )


def _card(result: SweepCellResult, images: _Images) -> str:
    cell = result.cell
    status = "PASS" if result.ok else "FAIL"
    if result.status in {"planned", "skipped", "skip"}:
        status = "SKIP"
    diff = result.visual_diff
    comparison = ""
    if diff is not None:
        comparison = f"<p>Diff ratio · {_text(f'{diff.diff_ratio:.2%}')} · {_text(diff.reason)}</p>"
    axes = (
        cell.platform,
        cell.preset,
        cell.runtime or "Default runtime",
        cell.locale,
        cell.appearance,
        f"Dynamic Type {cell.dynamic_type}",
        f"Posture {cell.posture}",
    )
    return (
        f"<article><h2>{_text(cell.device)} · {_text(cell.cell_id)}</h2>"
        f'<p><b class="{status.lower()}">{status}</b> {_text(result.status)}</p>'
        f"<p>{' · '.join(map(_text, axes))}</p>"
        f"<p>{_text(result.detail)}</p>{_warnings(result.warnings)}{comparison}"
        '<div class="images">'
        + images.figure("Screenshot", result.screenshot_png)
        + images.figure("Baseline", result.baseline_png, result.baseline_path)
        + images.figure("Visual diff", diff.diff_png if diff else None, result.diff_png_path)
        + "</div>"
        + _audit(result.a11y_report)
        + "</article>"
    )


def render_sweep_html_report(
    report: SweepReport, *, title: str | None = None, max_embed_bytes: int = _DEFAULT_BUDGET
) -> str:
    """Render the matrix with a shared limit on PNG bytes before base64 encoding."""
    if type(max_embed_bytes) is not int or max_embed_bytes < 0:
        raise FabricError("max_embed_bytes must be a non-negative integer")
    images = _Images(max_embed_bytes)
    heading = _text(title or f"Sweep · {report.sweep_name}")
    status = "FAIL" if not report.ok else ("SKIP" if report.dry_run else "PASS")
    classification = ""
    if not report.ok:
        kind = classify_sweep(report.ok, report.cells)
        classification = f"<b>{_text(kind.value)}</b>"
    duration = report.duration_ms
    if duration is None:
        duration = sum(cell.duration_ms for cell in report.cells)
    warnings = report.warnings + report.cleanup_warnings
    if report.trace_error:
        warnings += (report.trace_error,)
    compared = sum(cell.visual_diff is not None for cell in report.cells)
    cards = "".join(_card(cell, images) for cell in report.cells)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{heading}</title><style>{_STYLE}</style></head>
<body><header><h1>{heading}</h1>
<p><b class="{status.lower()}">{status}</b> {classification}
{_text(report.sweep_name)} · {_text(report.bundle_id or "No bundle ID")}</p>
<p>{_text(report.total_cells)} cells · {_text(report.passed_cells)} passed ·
{_text(report.failed_cells)} failed · {_text(f"{duration:.1f}")} ms</p>
<p>Baselines · {compared} compared · {_text(report.baselines_updated)} updated</p>
{_warnings(warnings)}</header><main>{cards}</main></body></html>
"""


def validate_sweep_html_path(
    output_path: Path | str, *, plan: SweepPlan | None = None, spec: SimboxProjectSpec | None = None
) -> Path:
    """Check the destination without creating anything, including during dry runs."""
    path = validate_driver_path(output_path, "--html-report")
    try:
        if plan is not None:
            target = path.resolve()
            if plan.trace_out is not None and target == plan.trace_out.resolve():
                raise FabricError("--html-report and --trace-out must use different paths")
            if plan.app_path is not None:
                app_resolved = plan.app_path.resolve()
                if target == app_resolved or target.is_relative_to(app_resolved):
                    raise FabricError(
                        f"--html-report must not overwrite or write inside --app: {path}"
                    )
            for directory, suffix in (
                (plan.baselines_dir, ".png"),
                (plan.diff_out_dir, ".diff.png"),
                (plan.a11y_baselines_dir, ".a11y.json"),
            ):
                if directory is None or target.parent != directory.resolve():
                    continue
                if target.name.endswith(suffix) and any(
                    target.name == cell.cell_id + suffix
                    for cell in expand_sweep_matrix(plan, spec=spec)
                ):
                    raise FabricError(f"--html-report would overwrite a sweep artifact: {path}")
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return path
    except (OSError, RuntimeError) as exc:
        raise FabricError(f"Cannot access --html-report {path}: {exc}") from exc
    if stat.S_ISLNK(mode):
        raise FabricError(f"Refusing symlink for --html-report: {path}")
    if not stat.S_ISREG(mode):
        raise FabricError(f"Expected a regular file for --html-report: {path}")
    return path


def write_sweep_html_report(
    report: SweepReport,
    output_path: Path | str,
    *,
    title: str | None = None,
    max_embed_bytes: int = _DEFAULT_BUDGET,
) -> Path:
    """Publish a complete offline report via a sibling temporary file."""
    path = validate_sweep_html_path(output_path)
    document = render_sweep_html_report(report, title=title, max_embed_bytes=max_embed_bytes)
    try:
        atomic_write_text(path, document, mode=0o600)
    except OSError as exc:
        raise FabricError(f"Cannot write --html-report {path}: {exc}") from exc
    return path
