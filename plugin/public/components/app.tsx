import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  EuiAccordion,
  EuiBadge,
  EuiBasicTable,
  EuiButton,
  EuiButtonEmpty,
  EuiButtonGroup,
  EuiCallOut,
  EuiCodeBlock,
  EuiFieldText,
  EuiFilePicker,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutHeader,
  EuiFormRow,
  EuiHealth,
  EuiInMemoryTable,
  EuiLink,
  EuiLoadingSpinner,
  EuiModal,
  EuiModalBody,
  EuiModalFooter,
  EuiModalHeader,
  EuiModalHeaderTitle,
  EuiPanel,
  EuiSpacer,
  EuiStat,
  EuiSwitch,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTextArea,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import { CoreStart } from '../../../../src/core/public';

const API = '/api/netaudit';
const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLOR: Record<string, string> = { critical: '#bd271e', high: '#e7664c', medium: '#d6bf57', low: '#6092c0', info: '#98a2b3' };
const SEV_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const COV: Record<string, [string, string]> = {
  issues: ['danger', 'Issues found'], clean: ['success', 'No issues'], limited: ['warning', 'Not fully assessed'],
  not_covered: ['subdued', 'Not assessed'],
};
const FW_SHORT: Record<string, string> = { nist: 'NIST 800-53', pci: 'PCI DSS', iso: 'ISO 27001', cis: 'CIS' };
const GRADE_COLOR: Record<string, string> = { A: 'success', B: 'success', C: 'warning', D: 'danger', F: 'danger' };

interface Device {
  id: number;
  name: string;
  content?: string;
  content_b64?: string;
  platform?: string;
  version?: string;
  extra: Record<string, string>;
  output?: string;
  info?: any;
  result?: any;
  error?: string;
}

let nextId = 1;

function errMsg(e: any): string {
  return e?.body?.message || e?.message || String(e);
}

async function readFile(f: File): Promise<Partial<Device>> {
  const buf = new Uint8Array(await f.arrayBuffer());
  const text = new TextDecoder('utf-8', { fatal: false }).decode(buf);
  const binary = buf.subarray(0, 4096).some((b) => b === 0) || f.name.toLowerCase().endsWith('.exp');
  if (!binary) return { content: text };
  let s = '';
  for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode(...Array.from(buf.subarray(i, i + 0x8000)));
  return { content_b64: btoa(s) };
}

function payload(d: Device) {
  return { name: d.name, content: d.content, content_b64: d.content_b64, platform: d.platform || '',
    version: d.version || '', extra: d.extra, output: d.output || '' };
}

// Binary downloads use the browser's fetch directly: core.http.fetch reads any response that isn't JSON
// as text, which corrupts PDF and Excel bytes (blank pages, unreadable workbooks).
async function postBinary(http: any, path: string, body: unknown): Promise<Blob> {
  const res = await fetch(http.basePath.prepend(path), {
    method: 'POST', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'osd-xsrf': 'true' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).message || msg; } catch (e) { /* not JSON */ }
    throw new Error(msg);
  }
  return res.blob();
}

function saveBlob(data: any, filename: string, type: string) {
  const blob = data instanceof Blob ? data : new Blob([data], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

const SevBadge = ({ s }: { s: string }) => <EuiBadge color={SEV_COLOR[s] || 'default'}>{SEV_LABEL[s] || s}</EuiBadge>;

function Counts({ c }: { c: any }) {
  return (
    <span className="ndaSevBar">
      {SEV.slice(0, 4).map((s) => (c?.[s] ? <EuiBadge key={s} color={SEV_COLOR[s]}>{c[s]} {s}</EuiBadge> : null))}
    </span>
  );
}

export const NetauditApp = ({ core }: { core: CoreStart }) => {
  const { http, notifications } = core;
  const toast = notifications.toasts;
  const [tab, setTab] = useState<'audit' | 'history' | 'risks'>('audit');
  const [status, setStatus] = useState<any>(null);
  const [statusErr, setStatusErr] = useState('');
  const [devices, setDevices] = useState<Device[]>([]);
  const [vulns, setVulns] = useState(true);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<number | null>(null);
  const [indexNote, setIndexNote] = useState<any>(null);
  const [customer, setCustomer] = useState(() => {
    try { return localStorage.getItem('netaudit.customer') || ''; } catch (e) { return ''; }
  });
  const [compare, setCompare] = useState<any>(null);
  const [selected, setSelected] = useState<Device[]>([]);

  useEffect(() => {
    http.get(`${API}/status`).then(setStatus).catch((e) => setStatusErr(errMsg(e)));
  }, [http]);

  const update = (id: number, patch: Partial<Device>) =>
    setDevices((ds) => ds.map((d) => (d.id === id ? { ...d, ...patch } : d)));

  const addFiles = async (files: FileList | null) => {
    if (!files || !files.length) return;
    const added: Device[] = [];
    for (const f of Array.from(files)) {
      const dev: Device = { id: nextId++, name: f.name, extra: {}, ...(await readFile(f)) };
      added.push(dev);
    }
    setDevices((ds) => [...ds, ...added]);
    for (const d of added) {
      try {
        const info = await http.post(`${API}/inspect`, { body: JSON.stringify({ name: d.name, content: d.content, content_b64: d.content_b64 }) });
        update(d.id, { info, platform: info.platform || '', version: info.version || '',
          error: info.supported === false ? info.error || 'Platform not recognised' : '' });
      } catch (e) {
        update(d.id, { error: errMsg(e) });
      }
    }
  };

  const analyse = async (only?: Device[]) => {
    const list = (only || devices).filter((d) => !d.error || d.result);
    if (!list.length) return;
    setBusy(true);
    try {
      const res = await http.post(`${API}/analyze`, { body: JSON.stringify({ check_vulns: vulns, devices: list.map(payload) }) });
      setDevices((ds) => ds.map((d) => {
        const i = list.findIndex((x) => x.id === d.id);
        if (i < 0) return d;
        const r = res.results[i];
        return r?.error ? { ...d, error: r.error, result: undefined } : { ...d, result: r, error: '' };
      }));
      setIndexNote({ indexed: res.indexed, error: res.index_error });
    } catch (e) {
      toast.addDanger({ title: 'Analysis failed', text: errMsg(e) });
    } finally {
      setBusy(false);
    }
  };

  const report = async (kind: 'pdf' | 'html' | 'xlsx', results: any[], base: string) => {
    try { localStorage.setItem('netaudit.customer', customer); } catch (e) { /* ignore */ }
    try {
      const blob = await postBinary(http, `${API}/report/${kind}`, { results, customer });
      saveBlob(blob, `${base}.${kind}`, blob.type);
    } catch (e) {
      toast.addDanger({ title: 'Report failed', text: errMsg(e) });
    }
  };

  const runCompare = async (before: Device, after: Device) => {
    setBusy(true);
    try {
      const res = await http.post(`${API}/compare`, { body: JSON.stringify({ check_vulns: vulns, before: payload(before), after: payload(after) }) });
      if (res.error) throw new Error(res.error);
      setCompare({ before, after, res });
    } catch (e) {
      toast.addDanger({ title: 'Comparison failed', text: errMsg(e) });
    } finally {
      setBusy(false);
    }
  };

  const analysed = devices.filter((d) => d.result);
  const pnames = useMemo(() => Object.fromEntries((status?.platforms || []).map((p: any) => [p.id, p.label])), [status]);
  const openDev = devices.find((d) => d.id === open);

  return (
    <div className="ndaApp">
      <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiTitle size="l"><h1>Network device audit</h1></EuiTitle>
          <EuiText size="s" color="subdued">
            Configuration review of firewalls, switches, routers and access points, with firmware CVEs from NVD, CISA KEV and EPSS.
          </EuiText>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          {status ? (
            <EuiText size="xs" color="subdued">
              netaudit {status.version} · {status.platforms?.length || 0} platforms ·{' '}
              {status.feeds ? (status.feeds.offline ? 'feeds offline (cache)' : 'feeds online') : 'feeds disabled'}
            </EuiText>
          ) : statusErr ? <EuiHealth color="danger">Engine unavailable</EuiHealth> : <EuiLoadingSpinner size="m" />}
        </EuiFlexItem>
      </EuiFlexGroup>
      {statusErr && (
        <>
          <EuiSpacer size="m" />
          <EuiCallOut title="The netaudit engine can't be reached" color="danger" iconType="alert">
            <p>{statusErr}</p>
          </EuiCallOut>
        </>
      )}
      <EuiSpacer size="m" />
      <EuiTabs>
        <EuiTab isSelected={tab === 'audit'} onClick={() => setTab('audit')}>Audit</EuiTab>
        <EuiTab isSelected={tab === 'history'} onClick={() => setTab('history')}>History</EuiTab>
        <EuiTab isSelected={tab === 'risks'} onClick={() => setTab('risks')}>Accepted risks</EuiTab>
      </EuiTabs>
      <EuiSpacer size="m" />

      {tab === 'audit' && (
        <>
          <EuiPanel>
            <EuiFlexGroup>
              <EuiFlexItem>
                <EuiFilePicker multiple display="large" initialPromptText="Drop configuration exports here, or click to choose"
                  onChange={addFiles} />
                <EuiSpacer size="xs" />
                <EuiText size="xs" color="subdued">
                  Analysed in memory by the netaudit engine on this server. Only the results are saved to the Wazuh indexer
                  {status?.store === false ? ' (saving is turned off)' : ` (${status?.indexPrefix || 'netaudit'}-audits and -findings)`}.
                  Secret values are never stored or shown.
                </EuiText>
              </EuiFlexItem>
              <EuiFlexItem grow={false} style={{ minWidth: 260 }}>
                <EuiSwitch label="Check firmware against NVD, CISA KEV and EPSS" checked={vulns} onChange={(e) => setVulns(e.target.checked)} />
                <EuiSpacer size="m" />
                <EuiButton fill isLoading={busy} isDisabled={!devices.length} onClick={() => analyse()}>
                  Analyse {devices.length || ''} device{devices.length === 1 ? '' : 's'}
                </EuiButton>
                <EuiSpacer size="s" />
                <EuiButtonEmpty size="s" isDisabled={!devices.length || busy} onClick={() => { setDevices([]); setIndexNote(null); }}>
                  Clear list
                </EuiButtonEmpty>
              </EuiFlexItem>
            </EuiFlexGroup>
          </EuiPanel>
          {indexNote?.error && (
            <>
              <EuiSpacer size="m" />
              <EuiCallOut title="Results were not saved to the Wazuh indexer" color="warning" iconType="alert">
                <p>{indexNote.error}. Give your role write access to the netaudit-* indices, or ask an administrator.</p>
              </EuiCallOut>
            </>
          )}
          <EuiSpacer size="m" />
          <DeviceTable devices={devices} onOpen={setOpen} selected={selected} setSelected={setSelected} pnames={pnames} />
          {analysed.length > 0 && (
            <>
              <EuiSpacer size="m" />
              <FleetNotes devices={analysed} />
              <EuiFlexGroup gutterSize="s" alignItems="flexEnd" wrap>
                <EuiFlexItem grow={false} style={{ minWidth: 260 }}>
                  <EuiFormRow label="Customer name on reports">
                    <EuiFieldText value={customer} placeholder="e.g. Acme Pvt Ltd" onChange={(e) => setCustomer(e.target.value)} />
                  </EuiFormRow>
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiButton iconType="document" onClick={() => report('pdf', analysed.map((d) => d.result), 'netaudit-report')}>PDF report</EuiButton>
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiButton iconType="exportAction" onClick={() => report('xlsx', analysed.map((d) => d.result), 'netaudit-report')}>Excel</EuiButton>
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiButtonEmpty onClick={() => report('html', analysed.map((d) => d.result), 'netaudit-report')}>HTML</EuiButtonEmpty>
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiToolTip content="Select the earlier and the later export of one device in the table">
                    <EuiButtonEmpty iconType="kqlSelector" isDisabled={selected.length !== 2 || busy}
                      onClick={() => runCompare(selected[0], selected[1])}>Compare selected (before / after)</EuiButtonEmpty>
                  </EuiToolTip>
                </EuiFlexItem>
              </EuiFlexGroup>
            </>
          )}
        </>
      )}
      {tab === 'history' && <History http={http} core={core} />}
      {tab === 'risks' && <Risks http={http} toast={toast} />}

      {openDev && (
        <DeviceFlyout dev={openDev} pnames={pnames} http={http} toast={toast} busy={busy} onClose={() => setOpen(null)}
          onChange={(patch) => update(openDev.id, patch)} onReanalyse={() => analyse([openDev])}
          onReport={(kind) => report(kind, [openDev.result], `${openDev.result?.hostname || 'device'}-report`)} />
      )}
      {compare && <CompareModal data={compare} onClose={() => setCompare(null)} customer={customer} http={http} toast={toast}
        payload={payload} vulns={vulns} />}
    </div>
  );
};

// --------------------------------------------------------------------------------------------
function DeviceTable({ devices, onOpen, selected, setSelected, pnames }: any) {
  if (!devices.length) {
    return (
      <EuiPanel color="subdued">
        <EuiText size="s" color="subdued">
          <p>No devices yet. Supported: Cisco IOS/IOS-XE, NX-OS, ASA and Business switches, FortiGate, Palo Alto, SonicWall,
            Check Point Gaia, Juniper, Aruba, HPE Comware, Huawei, MikroTik, Ruckus, Dell, Arista, VyOS/EdgeOS, OPNsense,
            pfSense, Open vSwitch and Realtek-based home routers.</p>
        </EuiText>
      </EuiPanel>
    );
  }
  const columns: any[] = [
    { field: 'name', name: 'Device', render: (_: any, d: Device) => (
      d.result ? <EuiLink onClick={() => onOpen(d.id)}><strong>{d.result.hostname}</strong></EuiLink>
        : <span>{d.info?.hostname || d.name}</span>) },
    { field: 'platform', name: 'Platform', render: (_: any, d: Device) => pnames[d.info?.platform] || d.info?.platform || '—' },
    { field: 'version', name: 'Firmware', render: (_: any, d: Device) => d.result?.version || d.version || '—' },
    { field: 'grade', name: 'Grade', width: '90px', render: (_: any, d: Device) => (d.result
      ? <EuiBadge color={GRADE_COLOR[d.result.grade]}>{d.result.grade} {d.result.score}</EuiBadge> : '') },
    { field: 'counts', name: 'Findings', render: (_: any, d: Device) => (d.result ? <Counts c={d.result.counts} /> : '') },
    { field: 'vulns', name: 'CVEs', width: '80px', render: (_: any, d: Device) => (d.result
      ? `${(d.result.vulns || []).length}${(d.result.vulns || []).some((v: any) => v.kev) ? ' (KEV)' : ''}` : '') },
    { field: 'state', name: 'Status', render: (_: any, d: Device) => {
      if (d.error) return <EuiHealth color="danger">{d.error}</EuiHealth>;
      const needs = (d.result?.needs || d.info?.needs || []).length;
      if (needs) return <EuiHealth color="warning">More information needed</EuiHealth>;
      return d.result ? <EuiHealth color="success">Analysed</EuiHealth> : <EuiHealth color="subdued">Ready</EuiHealth>;
    } },
    { name: '', width: '80px', render: (d: Device) => (d.result ? <EuiButtonEmpty size="xs" onClick={() => onOpen(d.id)}>Open</EuiButtonEmpty> : null) },
  ];
  return (
    <EuiBasicTable items={devices} itemId="id" columns={columns} isSelectable
      selection={{ selectable: (d: Device) => !!d.result, onSelectionChange: setSelected }} />
  );
}

function FleetNotes({ devices }: { devices: Device[] }) {
  const reuse = devices.filter((d) => d.result.findings.some((f: any) => /^FLEET-(CRED|SNMP)-001$/.test(f.check_id)));
  const names: Record<string, number> = {};
  devices.forEach((d) => { names[d.result.hostname] = (names[d.result.hostname] || 0) + 1; });
  const twins = Object.entries(names).filter(([, n]) => n > 1);
  return (
    <>
      {reuse.length > 0 && (
        <EuiCallOut size="s" color="warning" iconType="lock"
          title={`Credentials or SNMP communities are reused across ${reuse.length} devices: ${reuse.map((d) => d.result.hostname).join(', ')}`}>
          <p>See each device's Authentication and SNMP findings. Values are compared by fingerprint and never shown.</p>
        </EuiCallOut>
      )}
      {twins.length > 0 && (
        <EuiCallOut size="s" iconType="iInCircle"
          title={`${twins.map(([n, c]) => `${c} files are exports of ${n}`).join('; ')}: treated as versions of one device.`}>
          <p>Select the earlier and the later export and choose Compare selected to see what changed.</p>
        </EuiCallOut>
      )}
      {(reuse.length > 0 || twins.length > 0) && <EuiSpacer size="m" />}
    </>
  );
}

// --------------------------------------------------------------------------------------------
function DeviceFlyout({ dev, pnames, http, toast, busy, onClose, onChange, onReanalyse, onReport }: any) {
  const r = dev.result;
  const [tab, setTab] = useState('findings');
  const [sev, setSev] = useState<string[]>(['critical', 'high', 'medium', 'low']);
  const [query, setQuery] = useState('');
  const [accepting, setAccepting] = useState<any>(null);
  if (!r) return null;
  const findings = r.findings.filter((f: any) => (sev.includes(f.severity) || (f.severity === 'info' && sev.includes('info')))
    && (!query || `${f.title} ${f.check_id} ${f.evidence} ${f.category}`.toLowerCase().includes(query.toLowerCase())));
  const gaps = (r.coverage || []).filter((c: any) => c.status === 'limited' || c.status === 'not_covered').length;
  const revoke = async (id: string) => {
    try { await http.post(`${API}/risks/revoke`, { body: JSON.stringify({ id }) }); onReanalyse(); }
    catch (e) { toast.addDanger({ title: "Couldn't revoke", text: errMsg(e) }); }
  };
  return (
    <EuiFlyout onClose={onClose} size="l" ownFocus>
      <EuiFlyoutHeader hasBorder>
        <EuiFlexGroup alignItems="center" justifyContent="spaceBetween">
          <EuiFlexItem>
            <EuiTitle size="m"><h2>{r.hostname}</h2></EuiTitle>
            <EuiText size="s" color="subdued">
              {pnames[r.vendor] || r.vendor} · {r.role || 'device'}{r.model && r.model !== pnames[r.vendor] ? ` · ${r.model}` : ''}{r.version ? ` · firmware ${r.version}` : ''} · {r.source}
            </EuiText>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiFlexGroup gutterSize="s" responsive={false}>
              <EuiFlexItem grow={false}><EuiStat title={`${r.grade} ${r.score}`} description="Score" titleSize="s" titleColor={GRADE_COLOR[r.grade] === 'success' ? 'secondary' : 'danger'} /></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiButton size="s" iconType="document" onClick={() => onReport('pdf')}>PDF</EuiButton></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiButton size="s" onClick={() => onReport('xlsx')}>Excel</EuiButton></EuiFlexItem>
            </EuiFlexGroup>
          </EuiFlexItem>
        </EuiFlexGroup>
        <EuiSpacer size="s" />
        <EuiTabs size="s">
          <EuiTab isSelected={tab === 'findings'} onClick={() => setTab('findings')}>Misconfigurations ({r.findings.filter((f: any) => f.severity !== 'info').length})</EuiTab>
          <EuiTab isSelected={tab === 'vulns'} onClick={() => setTab('vulns')}>Vulnerabilities ({(r.vulns || []).length})</EuiTab>
          <EuiTab isSelected={tab === 'compliance'} onClick={() => setTab('compliance')}>Compliance</EuiTab>
          <EuiTab isSelected={tab === 'coverage'} onClick={() => setTab('coverage')}>Coverage{gaps ? ` (${gaps})` : ''}</EuiTab>
        </EuiTabs>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <MoreInfo dev={dev} http={http} toast={toast} busy={busy} onChange={onChange} onReanalyse={onReanalyse} />
        {tab === 'findings' && (
          <>
            <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
              <EuiFlexItem grow={false}>
                <EuiButtonGroup legend="Severity" type="multi" buttonSize="compressed"
                  options={SEV.map((s) => ({ id: s, label: `${SEV_LABEL[s]} ${r.counts[s] || 0}` }))}
                  idToSelectedMap={Object.fromEntries(SEV.map((s) => [s, sev.includes(s)]))}
                  onChange={(id: string) => setSev((x) => (x.includes(id) ? x.filter((y) => y !== id) : [...x, id]))} />
              </EuiFlexItem>
              <EuiFlexItem><EuiFieldText compressed placeholder="Search findings, checks, standards" value={query} onChange={(e) => setQuery(e.target.value)} /></EuiFlexItem>
            </EuiFlexGroup>
            <EuiSpacer size="m" />
            {findings.map((f: any, i: number) => (
              <FindingRow key={`${f.check_id}-${i}`} f={f} onAccept={() => setAccepting(f)} onRevoke={revoke} />
            ))}
            {!findings.length && <EuiText color="subdued" size="s"><p>No findings match.</p></EuiText>}
          </>
        )}
        {tab === 'vulns' && <Vulns r={r} />}
        {tab === 'compliance' && <Compliance r={r} />}
        {tab === 'coverage' && <Coverage r={r} />}
      </EuiFlyoutBody>
      {accepting && <AcceptModal f={accepting} hostname={r.hostname} http={http} toast={toast}
        onClose={() => setAccepting(null)} onDone={() => { setAccepting(null); onReanalyse(); }} />}
    </EuiFlyout>
  );
}

function FindingRow({ f, onAccept, onRevoke }: any) {
  const acc = f.accepted;
  const head = (
    <span className="ndaFindingTitle">
      <SevBadge s={f.severity} />
      <span style={acc && !acc.expired ? { color: '#69707d' } : undefined}>{f.title}</span>
      {/\(rule disabled\)/.test(f.title) && <EuiBadge>rule disabled</EuiBadge>}
      {acc && <EuiBadge color={acc.expired ? 'warning' : 'hollow'}>{acc.expired ? 'acceptance expired' : `accepted until ${acc.expires}`}</EuiBadge>}
      <EuiText size="xs" color="subdued"><span>{f.check_id}</span></EuiText>
    </span>
  );
  const tbl = f.table;
  return (
    <EuiPanel paddingSize="s" hasBorder style={{ marginBottom: 8 }} className="ndaFinding">
      <EuiAccordion id={`f-${f.check_id}-${f.title}`} buttonContent={head} initialIsOpen={f.severity === 'critical'}>
        <EuiSpacer size="s" />
        <EuiText size="s"><h5>Evidence{f.line ? ` (line ${f.line})` : ''}</h5></EuiText>
        <EuiCodeBlock fontSize="s" paddingSize="s" isCopyable={false} transparentBackground={false}>{f.evidence}</EuiCodeBlock>
        {tbl && tbl.rows?.length > 0 && (
          <>
            <EuiSpacer size="s" />
            <EuiText size="s"><h5>Affected items ({tbl.rows.length})</h5></EuiText>
            <EuiBasicTable compressed items={tbl.rows.map((row: any[], i: number) => ({ _i: i, ...Object.fromEntries(row.map((v, j) => [`c${j}`, String(v)])) }))}
              columns={(tbl.columns || []).map((c: string, j: number) => ({ field: `c${j}`, name: c }))} />
          </>
        )}
        <EuiSpacer size="s" />
        <EuiText size="s"><h5>What to do</h5><p>{f.recommendation}</p></EuiText>
        {f.fix && (<><EuiText size="s"><h5>Suggested configuration</h5></EuiText><EuiCodeBlock fontSize="s" paddingSize="s" isCopyable>{f.fix}</EuiCodeBlock></>)}
        {f.controls && (
          <>
            <EuiSpacer size="s" />
            <EuiText size="s"><h5>Standards</h5></EuiText>
            {Object.entries(f.controls).map(([fw, ids]: any) => <EuiBadge key={fw} color="hollow">{FW_SHORT[fw] || fw} {ids.join(', ')}</EuiBadge>)}
          </>
        )}
        <EuiSpacer size="s" />
        {acc ? (
          <EuiCallOut size="s" color={acc.expired ? 'warning' : 'primary'} title={acc.expired ? 'Risk acceptance expired' : 'Risk accepted'}>
            <p>{acc.owner} accepted this until {acc.expires}: {String(acc.reason).replace(/[.\s]*$/, '.')}</p>
            <EuiButtonEmpty size="xs" onClick={() => onRevoke(acc.id)}>Revoke acceptance</EuiButtonEmpty>
          </EuiCallOut>
        ) : f.severity !== 'info' ? <EuiButtonEmpty size="xs" iconType="check" onClick={onAccept}>Accept this risk…</EuiButtonEmpty> : null}
      </EuiAccordion>
    </EuiPanel>
  );
}

function AcceptModal({ f, hostname, http, toast, onClose, onDone }: any) {
  const plus = (d: number) => new Date(Date.now() + d * 864e5).toISOString().slice(0, 10);
  const [reason, setReason] = useState('');
  const [owner, setOwner] = useState('');
  const [expires, setExpires] = useState(plus(90));
  const [err, setErr] = useState('');
  const save = async () => {
    try {
      await http.post(`${API}/risks/accept`, { body: JSON.stringify({ hostname, check_id: f.check_id, title: f.title, reason, owner, expires }) });
      toast.addSuccess('Risk accepted');
      onDone();
    } catch (e) { setErr(errMsg(e)); }
  };
  return (
    <EuiModal onClose={onClose}>
      <EuiModalHeader><EuiModalHeaderTitle>Accept this risk</EuiModalHeaderTitle></EuiModalHeader>
      <EuiModalBody>
        <EuiText size="s" color="subdued"><p>{f.title} on {hostname}. The finding stays in every report, labelled as accepted, and stops
          lowering the score until the expiry date. It applies to later audits of this device too.</p></EuiText>
        <EuiFormRow label="Reason" fullWidth><EuiTextArea fullWidth value={reason} onChange={(e) => setReason(e.target.value)}
          placeholder="Why this is acceptable for now, and any compensating control" /></EuiFormRow>
        <EuiFormRow label="Owner"><EuiFieldText value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Name or team responsible" /></EuiFormRow>
        <EuiFormRow label="Expires (at most one year)"><EuiFieldText type="date" value={expires} min={plus(1)} max={plus(365)} onChange={(e) => setExpires(e.target.value)} /></EuiFormRow>
        {err && <EuiCallOut size="s" color="danger" title={err} />}
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty>
        <EuiButton fill onClick={save}>Accept risk</EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

function MoreInfo({ dev, http, toast, busy, onChange, onReanalyse }: any) {
  const needs = dev.result?.needs || dev.info?.needs || [];
  const [paste, setPaste] = useState(dev.output || '');
  const [found, setFound] = useState('');
  if (!needs.length) return null;
  const set = (key: string, value: string) => {
    if (key === 'version') onChange({ version: value });
    else onChange({ extra: { ...dev.extra, [key]: value } });
  };
  const read = async () => {
    try {
      const got = await http.post(`${API}/extract`, { body: JSON.stringify({ platform: dev.result?.vendor || dev.platform, text: paste }) });
      const keys = Object.keys(got);
      keys.forEach((k) => set(k, got[k]));
      onChange({ output: paste, ...(got.version ? { version: got.version } : {}), extra: { ...dev.extra, ...Object.fromEntries(keys.filter((k) => k !== 'version').map((k) => [k, got[k]])) } });
      setFound(keys.length ? `Found ${keys.map((k) => `${k} ${got[k]}`).join(' and ')}.` : 'Nothing recognised in that text.');
    } catch (e) { toast.addDanger({ title: "Couldn't read the text", text: errMsg(e) }); }
  };
  return (
    <>
      <EuiCallOut color="warning" iconType="help" title="More information needed">
        <p>The configuration file doesn't contain everything needed for a complete analysis of this device. Get these details from the
          device, add them here, and analyse again.</p>
        {needs.map((n: any) => (
          <div key={n.key} style={{ marginBottom: 12 }}>
            <EuiText size="s"><strong>{n.label}</strong> <EuiBadge color="hollow">{n.needed_for}</EuiBadge><br />{n.why}<br />
              <span className="ndaMuted">{n.how}</span>{(n.commands || []).length ? <><br />Command: {n.commands.map((c: string, i: number) => (
                <span key={c}>{i ? ' or ' : ''}<code>{c}</code></span>))}</> : null}
            </EuiText>
            <EuiFieldText compressed placeholder={n.placeholder} value={n.key === 'version' ? dev.version || '' : dev.extra[n.key] || ''}
              onChange={(e) => set(n.key, e.target.value)} aria-label={n.label} />
          </div>
        ))}
        <EuiAccordion id={`paste-${dev.id}`} buttonContent="Or paste the command output or status page and let netaudit read it">
          <EuiSpacer size="s" />
          <EuiTextArea fullWidth rows={4} value={paste} onChange={(e) => setPaste(e.target.value)} placeholder="Paste here. Only the model, manufacturer and version are kept." />
          <EuiSpacer size="xs" />
          <EuiButtonEmpty size="s" onClick={read} isDisabled={!paste.trim()}>Read details</EuiButtonEmpty> <span className="ndaMuted">{found}</span>
        </EuiAccordion>
        <EuiSpacer size="s" />
        <EuiButton size="s" fill isLoading={busy} onClick={onReanalyse}>Apply and analyse again</EuiButton>
      </EuiCallOut>
      <EuiSpacer size="m" />
    </>
  );
}

function Vulns({ r }: any) {
  const v = r.vulns || [];
  return (
    <>
      {r.feed_note && <EuiCallOut size="s" iconType="iInCircle" title={r.feed_note} />}
      <EuiSpacer size="s" />
      <EuiInMemoryTable items={v} pagination sorting search={{ box: { incremental: true, placeholder: 'Search CVEs' } }}
        columns={[
          { field: 'id', name: 'CVE', render: (id: string) => <EuiLink href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank">{id}</EuiLink> },
          { field: 'score', name: 'CVSS', sortable: true, width: '70px' },
          { field: 'priority', name: 'Priority', sortable: true },
          { field: 'kev', name: 'CISA KEV', render: (k: boolean) => (k ? <EuiBadge color="danger">Exploited</EuiBadge> : '') },
          { field: 'epss', name: 'EPSS', sortable: true, width: '70px' },
          { field: 'fixed_in', name: 'Fixed in' },
          { field: 'source', name: 'Matched from', render: (src: string, x: any) => (
              <EuiText size="xs">{src || 'NVD'}{x.match === 'unassessed' ? <> <EuiBadge color="warning">not assessed</EuiBadge></> : null}</EuiText>) },
          { field: 'remediation', name: 'What to do', width: '36%', render: (t: string) => <EuiText size="xs">{t}</EuiText> },
        ] as any} />
    </>
  );
}

function Compliance({ r }: any) {
  const fws = (r.compliance || []).filter((f: any) => f.controls.length);
  const [fw, setFw] = useState(fws[0]?.id || 'nist');
  if (!fws.length) return <EuiText color="subdued"><p>No findings to map to compliance frameworks.</p></EuiText>;
  const cur = fws.find((x: any) => x.id === fw) || fws[0];
  return (
    <>
      <EuiText size="s" color="subdued"><p>Controls each finding is evidence against. A cross-reference for auditors, not a certification result.</p></EuiText>
      <EuiButtonGroup legend="Framework" options={fws.map((x: any) => ({ id: x.id, label: `${x.name} (${x.controls.length})` }))}
        idSelected={cur.id} onChange={setFw} buttonSize="compressed" />
      <EuiSpacer size="m" />
      <EuiBasicTable items={cur.controls} columns={[
        { field: 'id', name: 'Control', width: '110px', render: (id: string) => <code>{id}</code> },
        { field: 'title', name: 'Requirement' },
        { field: 'findings', name: 'Findings', render: (idx: number[]) => (
          <div>{idx.map((i) => r.findings[i]).filter(Boolean).map((f: any, k: number) => (
            <div key={k}><SevBadge s={f.severity} /> {f.title}</div>))}</div>) },
      ] as any} />
    </>
  );
}

function Coverage({ r }: any) {
  const chk = r.checks || [];
  return (
    <>
      <EuiText size="s" color="subdued"><p>What could be checked for this device. Areas that couldn't be assessed are listed here and in the PDF.</p></EuiText>
      <EuiBasicTable items={r.coverage || []} columns={[
        { field: 'label', name: 'Area' },
        { field: 'status', name: 'Result', render: (s: string) => <EuiHealth color={COV[s]?.[0] || 'subdued'}>{COV[s]?.[1] || s}</EuiHealth> },
        { field: 'detail', name: 'Detail' },
      ] as any} />
      <EuiSpacer size="l" />
      <EuiTitle size="xs"><h3>Checks performed ({chk.length}, {chk.filter((c: any) => c.result === 'issue').length} with issues)</h3></EuiTitle>
      <EuiText size="xs" color="subdued"><p>“No issue” means the check ran and raised nothing; for checks that only apply when a feature is configured it can also mean the feature isn't used.</p></EuiText>
      <EuiInMemoryTable items={chk} pagination={{ initialPageSize: 50 }} sorting
        search={{ box: { incremental: true }, filters: [{ type: 'field_value_selection', field: 'result', name: 'Result', multiSelect: false,
          options: [{ value: 'issue', name: 'Issue' }, { value: 'no_issue', name: 'No issue' }] }] }}
        columns={[
          { field: 'id', name: 'Check', width: '130px', render: (id: string) => <code>{id}</code> },
          { field: 'title', name: 'What it looks for' },
          { field: 'result', name: 'Result', width: '110px', render: (x: string) => <EuiHealth color={x === 'issue' ? 'danger' : 'success'}>{x === 'issue' ? 'Issue' : 'No issue'}</EuiHealth> },
        ] as any} />
    </>
  );
}

// --------------------------------------------------------------------------------------------
function CompareModal({ data, onClose, customer, http, toast, payload, vulns }: any) {
  const { before, after, res } = data;
  const list = (title: string, items: any[], extra?: (f: any) => string) => (
    <>
      <EuiTitle size="xxs"><h4>{title} ({items.length})</h4></EuiTitle>
      {items.length ? items.map((f: any, i: number) => (
        <div key={i}><SevBadge s={f.severity} /> {f.title} <span className="ndaMuted">{f.check_id}{extra ? ` · ${extra(f)}` : ''}</span></div>))
        : <EuiText size="s" color="subdued"><p>None</p></EuiText>}
      <EuiSpacer size="m" />
    </>
  );
  const pdf = async () => {
    try {
      const blob = await postBinary(http, `${API}/report/change`, { check_vulns: vulns, before: payload(before), after: payload(after), customer });
      saveBlob(blob, `${res.after.hostname}-change-report.pdf`, 'application/pdf');
    } catch (e) { toast.addDanger({ title: 'Change report failed', text: errMsg(e) }); }
  };
  return (
    <EuiModal onClose={onClose} style={{ width: 900, maxWidth: '95vw' }}>
      <EuiModalHeader><EuiModalHeaderTitle>Before / after: {res.after.hostname}</EuiModalHeaderTitle></EuiModalHeader>
      <EuiModalBody>
        {!res.same_device && <EuiCallOut size="s" color="warning" title="Different hostname or platform: check you picked two exports of the same device" />}
        <EuiText size="s"><p>{res.before.source} ({res.before.grade} {res.before.score}) → {res.after.source} ({res.after.grade} {res.after.score})</p></EuiText>
        {list('New in the later export', res.new)}
        {list('Fixed since the earlier export', res.fixed)}
        {list('Severity changed', res.severity_changed, (f) => `was ${f.before}`)}
        <EuiText size="s" color="subdued"><p>{res.unchanged.length} findings unchanged. Firmware CVEs: {res.cves_fixed.length} no longer apply, {res.cves_new.length} new.</p></EuiText>
        <EuiAccordion id="diff" buttonContent={`Configuration changes: +${res.lines_added} / -${res.lines_removed} lines (secrets hidden)`}>
          <div className="ndaDiff">{res.config_diff.map((ln: string, i: number) => (
            <div key={i} className={ln.startsWith('+') ? 'ndaDiffAdd' : ln.startsWith('-') ? 'ndaDiffDel' : ''}>{ln || ' '}</div>))}</div>
        </EuiAccordion>
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onClose}>Close</EuiButtonEmpty>
        <EuiButton fill iconType="document" onClick={pdf}>Change report PDF</EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
}

function History({ http, core }: any) {
  const [rows, setRows] = useState<any[] | null>(null);
  const [err, setErr] = useState('');
  useEffect(() => {
    http.get(`${API}/history`).then((r: any) => { setRows(r.audits || []); setErr(r.error || ''); }).catch((e: any) => setErr(errMsg(e)));
  }, [http]);
  if (rows === null && !err) return <EuiLoadingSpinner size="l" />;
  return (
    <>
      <EuiText size="s" color="subdued">
        <p>Every audit run from this app is saved to the Wazuh indexer (netaudit-audits and netaudit-findings), with index patterns of the
          same names for Discover, dashboards, alerting and scheduled reports.</p>
      </EuiText>
      {err && <EuiCallOut size="s" color="warning" title={`History unavailable: ${err}`} />}
      <EuiSpacer size="s" />
      <EuiInMemoryTable items={rows || []} pagination sorting search={{ box: { incremental: true } }}
        columns={[
          { field: '@timestamp', name: 'Date', sortable: true, render: (t: string) => new Date(t).toLocaleString() },
          { field: 'device.hostname', name: 'Device', sortable: true },
          { field: 'device.platform', name: 'Platform' },
          { field: 'device.version', name: 'Firmware' },
          { field: 'grade', name: 'Grade', render: (g: string, a: any) => <EuiBadge color={GRADE_COLOR[g]}>{g} {a.score}</EuiBadge> },
          { field: 'counts', name: 'Findings', render: (c: any) => <Counts c={c} /> },
          { field: 'vulnerabilities', name: 'CVEs' },
          { field: 'accepted', name: 'Accepted' },
          { field: 'user', name: 'By' },
        ] as any} />
    </>
  );
}

function Risks({ http, toast }: any) {
  const [rows, setRows] = useState<any[] | null>(null);
  const load = useCallback(() => {
    http.get(`${API}/risks`).then((r: any) => setRows(r.accepted || [])).catch((e: any) => { setRows([]); toast.addDanger({ title: 'Accepted risks unavailable', text: errMsg(e) }); });
  }, [http, toast]);
  useEffect(load, [load]);
  const today = new Date().toISOString().slice(0, 10);
  if (rows === null) return <EuiLoadingSpinner size="l" />;
  return (
    <EuiInMemoryTable items={rows} pagination sorting search={{ box: { incremental: true } }}
      columns={[
        { field: 'hostname', name: 'Device', sortable: true },
        { field: 'check_id', name: 'Check', render: (c: string) => <code>{c}</code> },
        { field: 'title', name: 'Finding' },
        { field: 'owner', name: 'Owner' },
        { field: 'expires', name: 'Expires', sortable: true, render: (d: string) => (d < today ? <EuiHealth color="warning">{d} (expired)</EuiHealth> : d) },
        { field: 'reason', name: 'Reason' },
        { field: 'created_by', name: 'Accepted by' },
        { name: '', render: (x: any) => <EuiButtonEmpty size="xs" color="danger" onClick={async () => {
          try { await http.post(`${API}/risks/revoke`, { body: JSON.stringify({ id: x.id }) }); load(); }
          catch (e) { toast.addDanger({ title: "Couldn't revoke", text: errMsg(e) }); } }}>Revoke</EuiButtonEmpty> },
      ] as any} />
  );
}
