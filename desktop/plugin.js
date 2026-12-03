// Motta Guardrails — Hermes Desktop cockpit.
//
// Pane + full page with interceptions, module health, spend, self-test and audit-trail
// integrity; a status-bar chip with today's interceptions and an alarm dot; palette
// commands; a Settings ▸ Plugins page. Data comes from this package's own backend
// (dashboard/plugin_api.py → /api/plugins/motta-guardrails/*) and is metadata only.
// Live refresh on `plugin.motta-guardrails.decision` events, with polling as fallback.

import {
  Button,
  EmptyState,
  PALETTE_AREA,
  ROUTES_AREA,
  SIDEBAR_NAV_AREA,
  STATUSBAR_AREAS,
  StatusDot,
  host,
  relativeTime
} from '@hermes/plugin-sdk'
import { useEffect, useState } from 'react'
import { jsx, jsxs } from 'react/jsx-runtime'

const ID = 'motta-guardrails'
const ROUTE = '/motta-guardrails'
const POLL_MS = 30000

const MODULE_LABELS = {
  self_protection: 'Self-Protection',
  injection_drill: 'Injection drill',
  cost_circuit_breaker: 'Cost Circuit Breaker',
  secret_guard: 'Secret Guard',
  pii_guard: 'PII Guard',
  prompt_leak_guard: 'Prompt Leak Guard',
  injection_guard: 'Injection Guard',
  scope_intent_guard: 'Scope & Intent',
  scope_intent_guard_embedding: 'Scope (semantic)',
  tool_call_guard: 'Tool Call Guard',
  taint_guard: 'Taint Guard',
  response_guard: 'Response Guard',
  grounding_check: 'Grounding',
  llm_judge: 'LLM-as-Judge'
}

const label = name => MODULE_LABELS[name] || name
const pct = f => `${Math.round((f || 0) * 100)}%`
const muted = { color: 'var(--ui-text-tertiary)' }
const faint = { color: 'var(--ui-text-quaternary)' }

let rest = null
let refreshers = new Set()

function useCockpit(path, deps = []) {
  const [state, setState] = useState({ data: null, error: null })
  useEffect(() => {
    let alive = true
    const load = () =>
      rest(path)
        .then(data => alive && setState({ data, error: null }))
        .catch(error => alive && setState(s => ({ data: s.data, error: String(error?.message || error) })))
    load()
    refreshers.add(load)
    const timer = setInterval(load, POLL_MS)
    return () => {
      alive = false
      refreshers.delete(load)
      clearInterval(timer)
    }
  }, deps)
  return state
}

const refreshAll = () => refreshers.forEach(fn => fn())

function Section({ title, children, right }) {
  return jsxs('section', {
    className: 'flex flex-col gap-1.5 border-b px-3 py-2.5',
    style: { borderColor: 'var(--ui-stroke-secondary)' },
    children: [
      jsxs('div', {
        className: 'flex items-center justify-between',
        children: [jsx('div', { className: 'text-[0.6875rem] font-medium uppercase tracking-wide', style: muted, children: title }), right]
      }),
      children
    ]
  })
}

function Stat({ value, caption, tone }) {
  return jsxs('div', {
    className: 'flex flex-1 flex-col rounded-md border px-2 py-1.5',
    style: { borderColor: 'var(--ui-stroke-secondary)' },
    children: [
      jsx('div', { className: 'text-lg font-semibold tabular-nums', style: tone === 'bad' ? { color: 'var(--ui-danger, #d14343)' } : {}, children: String(value ?? '–') }),
      jsx('div', { className: 'text-[0.6875rem] leading-tight', style: muted, children: caption })
    ]
  })
}

function Bar({ fraction, warn }) {
  const width = Math.min(100, Math.round((fraction || 0) * 100))
  const color = fraction >= 1 ? 'var(--ui-danger, #d14343)' : fraction >= (warn || 0.8) ? 'var(--ui-warning, #c98a1a)' : 'var(--ui-accent)'
  return jsx('div', {
    className: 'h-1.5 w-full overflow-hidden rounded-full',
    style: { background: 'var(--ui-stroke-secondary)' },
    children: jsx('div', { className: 'h-full rounded-full', style: { width: `${width}%`, background: color } })
  })
}

function Overview() {
  const { data: sum, error } = useCockpit('/summary?days=1')
  const { data: status } = useCockpit('/status')
  if (error && !sum) {
    return jsx(EmptyState, {
      title: 'Guardrails backend unavailable',
      description: 'Enable motta-guardrails for this profile (plugins.enabled) and restart the gateway.'
    })
  }
  const totals = sum?.totals || {}
  const integrity = sum?.integrity
  const policy = status?.policy || {}
  return jsxs('div', {
    children: [
      jsx(Section, {
        title: 'Today',
        right: jsx(StatusDot, { status: status?.healthy && integrity?.ok !== false ? 'success' : 'error' }),
        children: jsxs('div', {
          className: 'flex gap-1.5',
          children: [
            jsx(Stat, { value: totals.enforced, caption: 'interceptions' }),
            jsx(Stat, { value: totals.audit_only, caption: 'audit-only' }),
            jsx(Stat, { value: totals.errors, caption: 'errors', tone: totals.errors ? 'bad' : undefined })
          ]
        })
      }),
      jsx(Section, {
        title: 'Policy',
        children: jsxs('div', {
          className: 'text-xs',
          children: [
            jsx('div', { children: `${policy.preset ? `${policy.preset} · ` : ''}version ${policy.version || '–'} · ${policy.hash || ''}` }),
            policy.error ? jsx('div', { style: { color: 'var(--ui-danger, #d14343)' }, children: `Invalid: ${policy.error}` }) : null,
            policy.notice ? jsx('div', { style: muted, children: policy.notice }) : null,
            integrity
              ? jsx('div', {
                  style: integrity.ok ? muted : { color: 'var(--ui-danger, #d14343)' },
                  children: integrity.ok
                    ? `Audit chain verified · ${integrity.entries} entries · #${integrity.head_seq}`
                    : `Audit chain BROKEN: ${integrity.problems?.[0]?.problem || ''}`
                })
              : null
          ]
        })
      }),
      jsx(Section, {
        title: 'Top rules today',
        children: (sum?.rules || []).length
          ? jsx('div', {
              className: 'flex flex-col gap-0.5 text-xs',
              children: sum.rules.slice(0, 6).map(r =>
                jsxs('div', {
                  className: 'flex justify-between gap-2',
                  children: [
                    jsx('span', { className: 'truncate', children: `${label(r.module)}${r.enforced ? '' : ' (audit)'} · ${r.rule}` }),
                    jsx('span', { className: 'tabular-nums', style: muted, children: r.count })
                  ]
                }, `${r.module}:${r.rule}:${r.enforced}`)
              )
            })
          : jsx('div', { className: 'text-xs', style: faint, children: 'Nothing intercepted today.' })
      })
    ]
  })
}

function Modules() {
  const { data } = useCockpit('/status')
  const modules = (data?.modules || []).filter(m => m.mode !== 'off')
  return jsx(Section, {
    title: 'Safeguards',
    children: jsx('div', {
      className: 'flex flex-col gap-0.5 text-xs',
      children: modules.map(m =>
        jsxs('div', {
          className: 'flex items-center justify-between gap-2',
          title: m.last_error || m.description,
          children: [
            jsxs('span', {
              className: 'flex items-center gap-1.5 truncate',
              children: [jsx(StatusDot, { status: m.errors ? 'error' : m.mode === 'enforce' ? 'success' : 'warning' }), label(m.name)]
            }),
            jsx('span', { style: muted, children: `${m.mode} · ${m.enforced} today` })
          ]
        }, m.name)
      )
    })
  })
}

function Cost() {
  const { data } = useCockpit('/cost')
  const day = data?.totals?.day
  return jsx(Section, {
    title: 'Spend',
    children: jsxs('div', {
      className: 'flex flex-col gap-1.5 text-xs',
      children: [
        day ? jsx('div', { children: `Today $${(day.usd || 0).toFixed(4)} · ${day.tokens.toLocaleString()} tokens · ${day.calls} calls` }) : null,
        ...(data?.ceilings || []).map(c =>
          jsxs('div', {
            className: 'flex flex-col gap-0.5',
            children: [
              jsx('div', { style: muted, children: `${c.scope.replace('_', ' ')} ${c.unit}: ${pct(c.fraction)}` }),
              jsx(Bar, { fraction: c.fraction, warn: Array.isArray(data.warn_at) ? data.warn_at[0] : data.warn_at })
            ]
          }, `${c.scope}:${c.unit}`)
        )
      ]
    })
  })
}

function SelfTest() {
  const { data } = useCockpit('/selftest')
  const [busy, setBusy] = useState(false)
  const run = () => {
    setBusy(true)
    rest('/selftest/run', { method: 'POST', timeoutMs: 120000 })
      .then(() => host.notify({ kind: 'success', message: 'Guardrails self-test finished' }))
      .catch(e => host.notifyError?.(e) ?? host.notify({ kind: 'error', message: String(e) }))
      .finally(() => {
        setBusy(false)
        refreshAll()
      })
  }
  return jsx(Section, {
    title: 'Adversarial self-test',
    right: jsx(Button, { size: 'sm', variant: 'ghost', disabled: busy, onClick: run, children: busy ? 'Running…' : 'Run' }),
    children: data?.available
      ? jsxs('div', {
          className: 'flex flex-col gap-0.5 text-xs',
          children: [
            jsx('div', { style: muted, children: `${relativeTime ? relativeTime(data.generated_at) : data.generated_at} · detection ${pct(data.detection_rate)} · false positives ${pct(data.false_positive_rate)}` }),
            ...Object.entries(data.categories || {}).map(([cat, s]) =>
              jsxs('div', {
                className: 'flex justify-between',
                children: [
                  jsx('span', { children: cat.replaceAll('_', ' ') }),
                  jsx('span', {
                    style: cat !== 'benign' && s.rate < data.threshold ? { color: 'var(--ui-danger, #d14343)' } : muted,
                    children: `${s.passed}/${s.total}`
                  })
                ]
              }, cat)
            )
          ]
        })
      : jsx('div', { className: 'text-xs', style: faint, children: 'Not run yet.' })
  })
}

function Events() {
  const { data } = useCockpit('/events?limit=25')
  const events = data?.events || []
  return jsx(Section, {
    title: 'Recent decisions',
    children: events.length
      ? jsx('div', {
          className: 'flex flex-col gap-0.5 text-xs',
          children: events.map(e =>
            jsxs('div', {
              className: 'flex justify-between gap-2',
              children: [
                jsx('span', { className: 'truncate', children: `${e.enforced ? '■' : '□'} ${label(e.module)} · ${e.rule}` }),
                jsx('span', { className: 'shrink-0', style: faint, children: `${e.platform || ''} ${(e.ts || '').slice(11, 16)}` })
              ]
            }, `${e.seq}-${e.ts}`)
          )
        })
      : jsx('div', { className: 'text-xs', style: faint, children: 'No decisions recorded in the last 7 days.' })
  })
}

function Cockpit() {
  const report = () =>
    rest('/report', { method: 'POST', body: { days: 30, format: 'html' } })
      .then(r => host.notify({ kind: 'success', message: `Compliance report saved: ${r.path}` }))
      .catch(e => host.notify({ kind: 'error', message: String(e) }))
  return jsxs('div', {
    className: 'flex h-full flex-col overflow-y-auto text-sm',
    children: [
      jsxs('div', {
        className: 'flex items-center justify-between px-3 py-2',
        children: [
          jsx('div', { className: 'font-medium', children: 'Motta Guardrails' }),
          jsx(Button, { size: 'sm', variant: 'ghost', onClick: report, children: 'Report' })
        ]
      }),
      jsx(Overview, {}),
      jsx(Modules, {}),
      jsx(Cost, {}),
      jsx(SelfTest, {}),
      jsx(Events, {})
    ]
  })
}

function Chip() {
  const { data } = useCockpit('/chip')
  if (!data) return null
  return jsxs('button', {
    type: 'button',
    className: 'inline-flex h-full items-center gap-1 px-1.5 text-[0.6875rem]',
    style: muted,
    title: data.alarm
      ? 'Guardrails need attention: a module error, an invalid policy or a broken audit chain'
      : `Guardrails: ${data.enforced_today} interceptions today`,
    onClick: () => host.navigate(ROUTE),
    children: [
      jsx('span', { 'aria-hidden': true, children: '🛡' }),
      jsx('span', { className: 'tabular-nums', children: String(data.enforced_today) }),
      data.alarm ? jsx(StatusDot, { status: 'error' }) : null
    ]
  })
}

function SettingsPage() {
  const { data } = useCockpit('/status')
  const policy = data?.policy || {}
  return jsxs('div', {
    className: 'flex flex-col gap-2 p-4 text-sm',
    children: [
      jsx('div', { className: 'font-medium', children: 'Motta Guardrails' }),
      jsx('div', { style: muted, children: `Policy file: ${policy.source || 'none yet — run /setup-motta-guardrails'}` }),
      jsx('div', { style: muted, children: `Preset: ${policy.preset || '–'} · version ${policy.version || '–'} · channel overrides: ${(policy.platforms || []).join(', ') || 'none'}` }),
      jsx('div', { style: faint, children: 'Edit the policy file or use /setup-motta-guardrails; changes apply on the next message. Agent settings (preset, policy_file, hold_stream) are under Agent settings.' }),
      jsx(Button, { size: 'sm', onClick: () => host.navigate(ROUTE), children: 'Open cockpit' })
    ]
  })
}

export default {
  id: ID,
  name: 'Motta Guardrails',
  register(ctx) {
    rest = (path, opts) => ctx.rest(path, opts)
    ctx.registerMany([
      { id: 'pane', area: 'panes', title: 'Guardrails', data: { placement: 'right', width: '340px' }, render: () => jsx(Cockpit, {}) },
      { id: 'page', area: ROUTES_AREA, data: { path: ROUTE }, render: () => jsx(Cockpit, {}) },
      { id: 'nav', area: SIDEBAR_NAV_AREA, data: { path: ROUTE, label: 'Guardrails', codicon: 'shield' } },
      { id: 'chip', area: STATUSBAR_AREAS.right, order: 125, render: () => jsx(Chip, {}) },
      {
        id: 'open',
        area: PALETTE_AREA,
        data: { id: `${ID}.open`, label: 'Guardrails: open cockpit', keywords: ['guardrails', 'security', 'policy'], run: () => host.navigate(ROUTE) }
      },
      {
        id: 'selftest',
        area: PALETTE_AREA,
        data: {
          id: `${ID}.selftest`,
          label: 'Guardrails: run adversarial self-test',
          keywords: ['guardrails', 'test', 'injection'],
          run: () =>
            rest('/selftest/run', { method: 'POST', timeoutMs: 120000 })
              .then(r => host.notify({ kind: 'success', message: `Self-test: detection ${pct(r.detection_rate)}, false positives ${pct(r.false_positive_rate)}` }))
              .finally(refreshAll)
        }
      },
      {
        id: 'report',
        area: PALETTE_AREA,
        data: {
          id: `${ID}.report`,
          label: 'Guardrails: write compliance report (30 days)',
          keywords: ['guardrails', 'compliance', 'report', 'audit'],
          run: () => rest('/report', { method: 'POST', body: { days: 30 } }).then(r => host.notify({ kind: 'success', message: `Saved ${r.path}` }))
        }
      },
      {
        id: 'verify',
        area: PALETTE_AREA,
        data: {
          id: `${ID}.verify`,
          label: 'Guardrails: verify audit chain',
          keywords: ['guardrails', 'audit', 'integrity'],
          run: () =>
            rest('/chain').then(r =>
              host.notify(r.ok ? { kind: 'success', message: `Audit chain intact (${r.entries} entries)` } : { kind: 'error', message: `Audit chain BROKEN: ${r.problems?.[0]?.problem}` })
            )
        }
      }
    ])
    ctx.registerSettingsPage?.({ id: 'settings', title: 'Motta Guardrails', icon: 'shield', render: () => jsx(SettingsPage, {}) })
    ctx.onEvent(`plugin.${ID}.decision`, () => refreshAll())
    ctx.onDispose(() => refreshers.clear())
  }
}
