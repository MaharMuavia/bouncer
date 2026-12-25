/**
 * Styles for the in-page panel. They live inside a closed shadow root, so they
 * neither leak into the provider's page nor can be overridden by it.
 * System fonts only: an extension that loads nothing from the network.
 */
export const STYLES = `
:host { all: initial; }
* { box-sizing: border-box; margin: 0; padding: 0; }

.panel, .pill, .gate {
  pointer-events: auto;
  font: 14px/1.5 "Segoe UI", system-ui, -apple-system, Roboto, "Helvetica Neue", Arial, sans-serif;
  color: #15140e;
  -webkit-font-smoothing: antialiased;
}
.mono, .bar, .sec-title, .tag, .dest, .kicker { font-family: ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace; }
.disp, .headline, .grade, .stamp, .gate-title, .btn, .pill { font-family: Impact, Haettenschweiler, "Arial Narrow Bold", "Arial Narrow", sans-serif; }

/* ── Panel ─────────────────────────────────────────────────────────────── */
.panel {
  position: fixed; top: 14px; right: 14px; width: 388px; max-width: calc(100vw - 28px);
  max-height: calc(100vh - 28px); overflow-y: auto; overscroll-behavior: contain;
  background: #f2eee2;
  box-shadow: 0 0 0 1px rgba(0,0,0,.5), 0 24px 60px -12px rgba(0,0,0,.6);
  border-top: 10px solid #15140e;
  animation: slide .32s cubic-bezier(.2,.8,.2,1) both;
}
.panel[data-verdict="block"], .panel[data-verdict="danger"] {
  border-top: 10px solid transparent;
  border-image: repeating-linear-gradient(-45deg, #b81a0c 0 12px, #15140e 12px 24px) 10;
}
.panel[data-verdict="caution"] { border-top-color: #8f5600; }
.panel[data-verdict="allow"] { border-top-color: #0a6f45; }
@keyframes slide { from { opacity: 0; transform: translateX(24px); } to { opacity: 1; transform: none; } }

.bar {
  display: flex; align-items: center; gap: 10px; padding: 9px 14px;
  font-size: 10px; letter-spacing: .14em; text-transform: uppercase; color: #6a6657;
  border-bottom: 1px dashed #cfc8b2;
}
.bar-right { margin-left: auto; }
.x { all: unset; cursor: pointer; width: 22px; height: 22px; display: grid; place-items: center; font: 700 16px/1 ui-monospace, monospace; color: #15140e; border: 1px solid #cfc8b2; }
.x:hover { background: #15140e; color: #f2eee2; }

.sec { padding: 13px 14px 14px; border-bottom: 1px dashed #cfc8b2; }
.sec-title { font-size: 10px; font-weight: 600; letter-spacing: .15em; text-transform: uppercase; color: #6a6657; margin-bottom: 8px; }

.row { display: flex; gap: 12px; align-items: flex-start; }
.grow { flex: 1; min-width: 0; }
.grade { width: 62px; height: 62px; flex: none; display: grid; place-items: center; font-size: 50px; line-height: 1; color: #f2eee2; background: #15140e; }
.panel[data-verdict="allow"] .grade { background: #0a6f45; }
.panel[data-verdict="caution"] .grade { background: #8f5600; }
.panel[data-verdict="danger"] .grade, .panel[data-verdict="block"] .grade { background: #b81a0c; }
.headline { font-size: 21px; font-weight: 400; line-height: 1.04; text-transform: uppercase; letter-spacing: .005em; }
.meter-row { display: flex; align-items: center; gap: 10px; margin-top: 9px; }
.meter { flex: 1; height: 7px; background: #e5dfcd; position: relative; }
.meter i { position: absolute; inset: 0 auto 0 0; background: #15140e; }
.panel[data-verdict="allow"] .meter i { background: #0a6f45; }
.panel[data-verdict="caution"] .meter i { background: #8f5600; }
.panel[data-verdict="danger"] .meter i, .panel[data-verdict="block"] .meter i { background: #b81a0c; }
.small { font-size: 10.5px; font-weight: 600; }
.stamp-row { display: flex; justify-content: flex-end; margin-top: 2px; }
.stamp { font-size: 22px; letter-spacing: .06em; text-transform: uppercase; padding: 3px 10px 2px; border: 3px solid currentColor; border-radius: 5px; transform: rotate(-7deg); opacity: .86; color: #15140e; }
.panel[data-verdict="allow"] .stamp { color: #0a6f45; }
.panel[data-verdict="caution"] .stamp { color: #8f5600; }
.panel[data-verdict="danger"] .stamp, .panel[data-verdict="block"] .stamp { color: #b81a0c; }

.line { font-size: 13.5px; margin-bottom: 4px; }
.note { font-size: 12.5px; color: #6a6657; }
.fog { color: #6a6657; }
.strong { font-size: 13.5px; font-weight: 650; line-height: 1.3; }
.flag { color: #b81a0c; }
.dest { display: inline-block; background: #15140e; color: #f2eee2; font-size: 13px; font-weight: 600; padding: 1px 7px; word-break: break-all; }
.tag { display: inline-block; margin-left: 6px; font-size: 9.5px; font-weight: 600; letter-spacing: .08em; text-transform: uppercase; padding: 1px 5px; border: 1px solid #cfc8b2; color: #6a6657; vertical-align: middle; }
.tag.bad { border-color: #b81a0c; color: #b81a0c; }

.list { list-style: none; display: grid; gap: 9px; }
.list li { display: flex; gap: 10px; }
.pips { display: inline-flex; gap: 2px; flex: none; margin-top: 4px; }
.pips i { width: 4px; height: 11px; background: #cfc8b2; }
.pips[data-sev="1"] i:nth-child(-n+1), .pips[data-sev="2"] i:nth-child(-n+2) { background: #15140e; }
.pips[data-sev="3"] i:nth-child(-n+3) { background: #8f5600; }
.pips[data-sev="4"] i { background: #b81a0c; }

.steps { margin: 8px 0 0 12px; padding: 0; list-style: none; counter-reset: s; border-left: 2px solid #15140e; }
.steps li { counter-increment: s; position: relative; padding: 4px 0 4px 20px; font-size: 13px; }
.steps li::before { content: counter(s); position: absolute; left: -10px; top: 5px; width: 18px; height: 18px; display: grid; place-items: center; background: #15140e; color: #f2eee2; font: 600 10px/1 ui-monospace, monospace; }
.steps.light { border-left-color: #e4ff1a; }
.steps.light li { color: #ece8da; font-size: 15px; padding: 6px 0 6px 24px; }
.steps.light li::before { background: #e4ff1a; color: #0c0c0a; }

.advice { list-style: none; display: grid; gap: 5px; }
.advice li { font-size: 13.5px; padding-left: 18px; position: relative; }
.advice li::before { content: "→"; position: absolute; left: 0; font-family: ui-monospace, monospace; font-weight: 700; }

.btn { all: unset; cursor: pointer; display: inline-block; margin-top: 9px; padding: 7px 12px 6px; background: #15140e; color: #f2eee2; font-family: Impact, Haettenschweiler, "Arial Narrow Bold", sans-serif; font-size: 14px; letter-spacing: .06em; text-transform: uppercase; }
.btn:hover { opacity: .86; }
.btn:focus-visible, .x:focus-visible, .pill:focus-visible { outline: 3px solid #e4ff1a; outline-offset: 2px; }

.foot { display: flex; justify-content: space-between; align-items: center; padding: 10px 14px 12px; font-size: 11.5px; }
.foot a { color: #15140e; font-weight: 650; }

/* ── Minimised pill ────────────────────────────────────────────────────── */
.pill { all: unset; pointer-events: auto; cursor: pointer; position: fixed; top: 14px; right: 14px; display: flex; align-items: center; gap: 9px; padding: 0 14px 0 0; background: #f2eee2; color: #15140e; font-family: Impact, Haettenschweiler, "Arial Narrow Bold", sans-serif; font-size: 15px; letter-spacing: .05em; text-transform: uppercase; box-shadow: 0 0 0 1px rgba(0,0,0,.5), 0 10px 30px -8px rgba(0,0,0,.6); }
.pill b { width: 36px; height: 36px; display: grid; place-items: center; background: #15140e; color: #f2eee2; font-size: 26px; font-weight: 400; }
.pill[data-verdict="allow"] b { background: #0a6f45; }
.pill[data-verdict="caution"] b { background: #8f5600; }
.pill[data-verdict="danger"] b, .pill[data-verdict="block"] b { background: #b81a0c; }

/* ── Device-code gate ──────────────────────────────────────────────────── */
.gate { position: fixed; inset: 0; display: grid; place-items: center; padding: 20px; background: rgba(12,12,10,.93); backdrop-filter: blur(6px); animation: fade .25s ease both; }
@keyframes fade { from { opacity: 0; } to { opacity: 1; } }
.gate-card { width: 100%; max-width: 620px; background: #15150f; border: 1px solid #2c2c22; box-shadow: 0 40px 100px -20px #000; }
.tape { height: 14px; background: repeating-linear-gradient(-45deg, #e4ff1a 0 14px, #0c0c0a 14px 28px); }
.gate-body { padding: 30px 34px 30px; color: #ece8da; }
.kicker { font-size: 11px; letter-spacing: .16em; text-transform: uppercase; color: #a3a091; }
.gate-title { margin-top: 12px; font-size: clamp(38px, 7vw, 62px); line-height: .95; font-weight: 400; text-transform: uppercase; color: #e4ff1a; }
.gate-title.red { color: #ff4130; }
.gate-text { margin-top: 16px; font-size: 16.5px; line-height: 1.5; color: #ece8da; }
.gate-text.flag { color: #ffb21f; font-size: 14.5px; }
.gate-actions { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 26px; }
.btn.big { margin: 0; padding: 13px 20px 11px; font-size: 19px; background: #e4ff1a; color: #0c0c0a; border: 2px solid #e4ff1a; }
.btn.big.deny { background: #ff4130; border-color: #ff4130; color: #fff; }
.btn.big.ghost { background: transparent; color: #ece8da; border-color: #4a4a3c; }
.btn.big.ghost:hover { border-color: #e4ff1a; color: #e4ff1a; opacity: 1; }
.gate-foot { margin-top: 18px; font-size: 12.5px; color: #a3a091; }

@media (prefers-reduced-motion: reduce) { .panel, .gate { animation: none; } }
`;
