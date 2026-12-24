import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  EuiAccordion,
  EuiBadge,
  EuiBasicTable,
  EuiButton,
  EuiButtonEmpty,
  EuiButtonIcon,
  EuiCallOut,
  EuiCheckboxGroup,
  EuiCodeBlock,
  EuiDescriptionList,
  EuiFieldNumber,
  EuiFieldText,
  EuiFilePicker,
  EuiFlexGroup,
  EuiFlexItem,
  EuiFlyout,
  EuiFlyoutBody,
  EuiFlyoutHeader,
  EuiFormRow,
  EuiHorizontalRule,
  EuiInMemoryTable,
  EuiLink,
  EuiLoadingSpinner,
  EuiPanel,
  EuiProgress,
  EuiSelect,
  EuiSpacer,
  EuiStat,
  EuiSwitch,
  EuiTab,
  EuiTabs,
  EuiText,
  EuiTitle,
  EuiToolTip,
} from '@elastic/eui';
import { CoreStart } from '../../../../src/core/public';

const API = '/api/netaudit/ot';
const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLOR: Record<string, string> = { critical: '#bd271e', high: '#e7664c', medium: '#d6bf57', low: '#6092c0',
  info: '#98a2b3', none: '#d3dae6' };
const LEVELS = ['5', '4', '3.5', '3', '2', '1', '0'];
const LEVEL_NAME: Record<string, string> = { '5': 'Level 5 - enterprise / internet', '4': 'Level 4 - business network',
  '3.5': 'Level 3.5 - industrial DMZ', '3': 'Level 3 - site operations', '2': 'Level 2 - supervisory control',
  '1': 'Level 1 - basic control', '0': 'Level 0 - field devices', '': 'Not placed' };
const ACTIONS: Record<string, string> = { write: 'Write values / commands', program: 'Program download/upload',
  mode: 'Change operating mode', firmware: 'Update firmware', restart: 'Restart / reset', config: 'Change configuration',
  discovery: 'Discovery / scanning', all: 'Everything' };
const PORT_PROTOS: Record<string, string> = { modbus: 'Modbus/TCP', s7: 'S7comm / ISO-TSAP', enip: 'EtherNet/IP',
  dnp3: 'DNP3', iec104: 'IEC 60870-5-104', opcua: 'OPC UA', bacnet: 'BACnet/IP (UDP)', fins: 'Omron FINS',
  mqtt: 'MQTT', http: 'HTTP', melsec: 'MELSEC MC protocol', ads: 'Beckhoff ADS' };
const ROLES = ['PLC / controller', 'RTU / outstation', 'IED / protection relay', 'I/O module / field device', 'Drive',
  'HMI / SCADA', 'Engineering workstation', 'Historian / data server', 'Building automation controller', 'PMU',
  'Phasor data concentrator', 'Protocol gateway', 'Network switch', 'Router / gateway', 'Windows host',
  'Domain controller', 'IT server', 'Printer', 'Camera', 'Linux/Unix host'];
const CHANGE_KINDS = ['program_download', 'program_upload', 'program_modify', 'mode_change', 'firmware', 'restart',
  'config', 'time', 'security', 'force_io', 'dos', 'file_write', 'file_delete', 'block_reporting', 'write', 'command'];

const errMsg = (e: any) => e?.body?.message || e?.message || String(e);
const t = (ts?: number | null) => (ts ? new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19) : '-');
const dur = (s: number) => (s < 120 ? `${Math.round(s)} s` : s < 7200 ? `${Math.round(s / 60)} min`
  : s < 172800 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} days`);
const mb = (b: number) => (b > 1048576 ? `${(b / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1024))} KB`);
const SevBadge = ({ s }: { s: string }) => <EuiBadge color={SEV_COLOR[s] || 'default'}>{s}</EuiBadge>;
const name = (a: any) => a?.name || a?.hostname || '';
const addr = (a: any) => a?.ip || a?.mac || a?.key;

async function postBinary(http: any, path: string, body: unknown): Promise<Blob> {
  const res = await fetch(http.basePath.prepend(path), {
    method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'osd-xsrf': 'true' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).message || msg; } catch (e) { /* not JSON */ }
    throw new Error(msg);
  }
  return res.blob();
}

function saveBlob(blob: Blob, filename: string) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

function upload(http: any, path: string, file: File, onProgress: (f: number) => void): Promise<any> {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open('POST', http.basePath.prepend(path));
    x.withCredentials = true;
    x.setRequestHeader('osd-xsrf', 'true');
    x.setRequestHeader('Content-Type', 'application/octet-stream');
    x.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    x.onload = () => {
      let body: any = {};
      try { body = JSON.parse(x.responseText); } catch (e) { /* not JSON */ }
      if (x.status >= 200 && x.status < 300) resolve(body);
      else reject(new Error(body.message || body.error || `${file.name}: upload failed (${x.status})`));
    };
    x.onerror = () => reject(new Error(`${file.name}: upload failed (network error)`));
    x.send(file);
  });
}

// --------------------------------------------------------------------------------------------
export const OtApp = ({ core }: { core: CoreStart }) => {
  const { http, notifications } = core;
  const toast = notifications.toasts;
  const [tab, setTab] = useState<'discover' | 'admin'>('discover');
  const [status, setStatus] = useState<any>(null);
  const [statusErr, setStatusErr] = useState('');
  const [jobs, setJobs] = useState<any[]>([]);
  const [files, setFiles] = useState<File[]>([]);
  const [note, setNote] = useState('');
  const [up, setUp] = useState<{ name: string; frac: number } | null>(null);
  const [job, setJob] = useState<any>(null);
  const [result, setResult] = useState<any>(null);
  const [indexNote, setIndexNote] = useState<any>(null);
  const [pickerKey, setPickerKey] = useState(0);

  const loadStatus = useCallback(async () => {
    try {
      setStatus(await http.get(`${API}/status`));
      setStatusErr('');
    } catch (e) {
      setStatusErr(errMsg(e));
    }
  }, [http]);
  const loadJobs = useCallback(async () => {
    try {
      setJobs((await http.get(`${API}/jobs`)).jobs || []);
    } catch (e) { /* status shows the error */ }
  }, [http]);
  useEffect(() => { loadStatus(); loadJobs(); }, [loadStatus, loadJobs]);

  const openResult = useCallback(async (j: any) => {
    try {
      const r = await http.get(`${API}/jobs/${j.id}/result`);
      setResult(r);
      setJob(j);
      if (!j.indexed) {
        try {
          setIndexNote(await http.post(`${API}/jobs/${j.id}/index`, { body: '{}' }));
        } catch (e) {
          setIndexNote({ index_error: errMsg(e) });
        }
      } else {
        setIndexNote(j.indexed);
      }
    } catch (e) {
      toast.addDanger(errMsg(e));
    }
  }, [http, toast]);

  // poll the running analysis
  useEffect(() => {
    if (!job || !['queued', 'running'].includes(job.status)) return undefined;
    const timer = setInterval(async () => {
      try {
        const j = await http.get(`${API}/jobs/${job.id}`);
        setJob(j);
        if (j.status === 'done') {
          openResult(j);
          loadJobs();
        } else if (['failed', 'cancelled'].includes(j.status)) {
          loadJobs();
        }
      } catch (e) { /* keep polling */ }
    }, 1500);
    return () => clearInterval(timer);
  }, [job, http, openResult, loadJobs]);

  const analyse = async () => {
    setResult(null);
    setIndexNote(null);
    try {
      const j = await http.post(`${API}/jobs`, { body: JSON.stringify({ note }) });
      for (const f of files) {
        setUp({ name: f.name, frac: 0 });
        await upload(http, `${API}/jobs/${j.id}/files?name=${encodeURIComponent(f.name)}`, f,
          (frac) => setUp({ name: f.name, frac }));
      }
      setUp(null);
      setJob(await http.post(`${API}/jobs/${j.id}/start`, { body: '{}' }));
      setFiles([]);
      setPickerKey((k) => k + 1);
      loadJobs();
    } catch (e) {
      setUp(null);
      toast.addDanger(errMsg(e));
    }
  };

  const admin = !!status?.you?.admin;
  const total = files.reduce((n, f) => n + f.size, 0);
  const tooBig = status && files.find((f) => f.size > status.max_pcap_mb * 1048576);

  return (
    <div className="ndaApp">
      <EuiFlexGroup alignItems="center" justifyContent="spaceBetween" responsive={false}>
        <EuiFlexItem grow={false}><EuiTitle size="l"><h1>OT asset discovery</h1></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiText size="xs" color="subdued">
            {status ? <>otdiscovery {status.version} &middot; {status.you?.user}{admin ? ' (administrator)' : ''}
              {status.baseline ? ` · baseline ${status.baseline.devices} devices` : ' · no baseline'}
              {` · ${status.zones} zones`}</> : statusErr ? '' : <EuiLoadingSpinner size="s" />}
          </EuiText>
        </EuiFlexItem>
      </EuiFlexGroup>
      {statusErr && <><EuiSpacer size="s" /><EuiCallOut color="danger" iconType="alert" title="OT discovery engine unavailable">{statusErr}</EuiCallOut></>}
      <EuiSpacer size="m" />
      <EuiTabs>
        <EuiTab isSelected={tab === 'discover'} onClick={() => setTab('discover')}>Discover</EuiTab>
        {admin && <EuiTab isSelected={tab === 'admin'} onClick={() => setTab('admin')}>Administration</EuiTab>}
      </EuiTabs>
      <EuiSpacer size="m" />
      {tab === 'admin' && admin ? <Admin http={http} toast={toast} jobs={jobs} status={status} onSaved={loadStatus} /> : (
        <>
          <EuiPanel paddingSize="m">
            <EuiText size="s"><p>Upload packet captures (pcap or pcapng, gzip-compressed is fine) taken from a SPAN
              port or TAP in the control network. Analysis is passive: nothing is ever sent to the devices.
              Longer captures find more: aim for 24 hours or more.</p></EuiText>
            <EuiSpacer size="s" />
            <EuiFlexGroup>
              <EuiFlexItem>
                <EuiFilePicker key={pickerKey} multiple initialPromptText="Select or drop capture files"
                  accept=".pcap,.pcapng,.cap,.gz,.pcap.gz,.pcapng.gz"
                  onChange={(l: FileList | null) => setFiles(l ? Array.from(l) : [])} display="large" />
              </EuiFlexItem>
              <EuiFlexItem grow={false} style={{ minWidth: 280 }}>
                <EuiFormRow label="Note (site, capture point)">
                  <EuiFieldText value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Line 2 cell switch SPAN" />
                </EuiFormRow>
                <EuiSpacer size="s" />
                <EuiButton fill iconType="play" onClick={analyse} isDisabled={!files.length || !!up || !!tooBig ||
                  ['queued', 'running'].includes(job?.status)}>
                  Analyse {files.length ? `${files.length} file(s), ${mb(total)}` : ''}
                </EuiButton>
                {tooBig && <EuiText size="xs" color="danger"><p>{tooBig.name} is larger than the {status.max_pcap_mb} MB limit.</p></EuiText>}
              </EuiFlexItem>
            </EuiFlexGroup>
            {up && <><EuiSpacer size="s" /><EuiProgress value={Math.round(up.frac * 100)} max={100} size="m"
              label={`Uploading ${up.name}`} valueText /></>}
            {job && ['queued', 'running'].includes(job.status) && <>
              <EuiSpacer size="s" />
              <EuiProgress value={Math.round((job.progress || 0) * 100)} max={100} size="m" color="primary"
                label={`Analysing: ${job.stage}`} valueText />
              <EuiButtonEmpty size="xs" onClick={() => http.post(`${API}/jobs/${job.id}/cancel`, { body: '{}' })}>Cancel</EuiButtonEmpty>
            </>}
            {job?.status === 'failed' && <><EuiSpacer size="s" /><EuiCallOut color="danger" title="Analysis failed">{job.error}</EuiCallOut></>}
          </EuiPanel>
          <EuiSpacer size="m" />
          {result ? <Result http={http} toast={toast} res={result} job={job} admin={admin} indexNote={indexNote}
            onClose={() => setResult(null)} onBaseline={loadStatus} /> :
            <Jobs jobs={jobs} onOpen={openResult} onDelete={async (j: any) => {
              try { await http.post(`${API}/jobs/${j.id}/delete`, { body: '{}' }); loadJobs(); } catch (e) { toast.addDanger(errMsg(e)); }
            }} />}
        </>
      )}
    </div>
  );
};

const Jobs = ({ jobs, onOpen, onDelete }: any) => (
  <EuiPanel paddingSize="m">
    <EuiTitle size="xs"><h3>Analyses</h3></EuiTitle>
    <EuiSpacer size="s" />
    <EuiBasicTable items={jobs} noItemsMessage="No analyses yet" columns={[
      { field: 'created', name: 'Started', render: (v: number) => t(v), width: '160px' },
      { field: 'user', name: 'By', width: '120px' },
      { field: 'note', name: 'Note' },
      { field: 'files', name: 'Captures', render: (f: any[]) => f.map((x) => x.name).join(', ') },
      { field: 'status', name: 'Status', width: '100px', render: (s: string, j: any) => s === 'failed'
        ? <EuiToolTip content={j.error}><EuiBadge color="danger">failed</EuiBadge></EuiToolTip> : <EuiBadge>{s}</EuiBadge> },
      { field: 'summary', name: 'Devices', width: '80px', render: (s: any) => s?.assets ?? '-' },
      { field: 'summary', name: 'Findings', render: (s: any) => (s ? SEV.slice(0, 4).map((k) => s.findings?.[k]
        ? <EuiBadge key={k} color={SEV_COLOR[k]}>{s.findings[k]}</EuiBadge> : null) : '-') },
      { name: '', width: '110px', actions: [
        { name: 'Open', description: 'Open results', icon: 'eye', type: 'icon', available: (j: any) => j.status === 'done', onClick: onOpen },
        { name: 'Delete', description: 'Delete this analysis', icon: 'trash', type: 'icon', color: 'danger', onClick: onDelete },
      ] },
    ]} />
  </EuiPanel>
);

// --------------------------------------------------------------------------------------------
const Result = ({ http, toast, res, job, admin, indexNote, onClose, onBaseline }: any) => {
  const [sub, setSub] = useState<'assets' | 'map' | 'findings' | 'vulns' | 'activity'>('findings');
  const [open, setOpen] = useState<string | null>(null);
  const [customer, setCustomer] = useState('');
  const s = res.summary;
  const byKey = useMemo(() => Object.fromEntries(res.assets.map((a: any) => [a.key, a])), [res]);
  const label = (k: string) => (byKey[k] ? `${addr(byKey[k])}${name(byKey[k]) ? ` (${name(byKey[k])})` : ''}` : k);
  const download = async (fmt: string) => {
    try {
      saveBlob(await postBinary(http, `${API}/jobs/${res.id}/report/${fmt}`, { customer }), `ot-discovery-${res.id}.${fmt}`);
    } catch (e) {
      toast.addDanger(errMsg(e));
    }
  };
  const baseline = async (mode: string) => {
    try {
      const b = await http.post(`${API}/baseline`, { body: JSON.stringify({ job: res.id, mode }) });
      toast.addSuccess(`Baseline ${mode === 'merge' ? 'updated' : 'set'}: ${b.devices} devices, ${b.paths} OT paths`);
      onBaseline();
    } catch (e) {
      toast.addDanger(errMsg(e));
    }
  };
  const real = res.findings.filter((f: any) => f.severity !== 'info');
  return (
    <EuiPanel paddingSize="m">
      <EuiFlexGroup justifyContent="spaceBetween" alignItems="center" wrap>
        <EuiFlexItem grow={false}>
          <EuiTitle size="s"><h2>Analysis {res.id}{res.note ? ` - ${res.note}` : ''}</h2></EuiTitle>
          <EuiText size="xs" color="subdued">{t(s.start)} to {t(s.end)} UTC ({dur(s.duration_s)}) &middot; {s.packets.toLocaleString()} packets
            &middot; {s.files.map((f: any) => f.name).join(', ')} &middot; by {res.user}</EuiText>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFlexGroup gutterSize="s" responsive={false} wrap>
            <EuiFlexItem grow={false}><EuiFieldText compressed placeholder="Customer name for reports" value={customer}
              onChange={(e) => setCustomer(e.target.value)} /></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" iconType="document" onClick={() => download('pdf')}>PDF</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" iconType="visTable" onClick={() => download('xlsx')}>Excel</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" iconType="console" onClick={() => download('html')}>HTML</EuiButton></EuiFlexItem>
            {admin && <EuiFlexItem grow={false}><EuiButton size="s" iconType="check" onClick={() => baseline('replace')}>Set as baseline</EuiButton></EuiFlexItem>}
            {admin && <EuiFlexItem grow={false}><EuiButtonEmpty size="s" onClick={() => baseline('merge')}>Add to baseline</EuiButtonEmpty></EuiFlexItem>}
            <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="cross" onClick={onClose}>Close</EuiButtonEmpty></EuiFlexItem>
          </EuiFlexGroup>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup wrap>
        <EuiFlexItem><EuiStat title={s.assets} description="Devices" titleSize="m" /></EuiFlexItem>
        <EuiFlexItem><EuiStat title={s.ot_assets} description="OT devices" titleSize="m" /></EuiFlexItem>
        {SEV.slice(0, 4).map((k) => <EuiFlexItem key={k}><EuiStat title={s.findings?.[k] || 0} description={k}
          titleColor={SEV_COLOR[k]} titleSize="m" /></EuiFlexItem>)}
        <EuiFlexItem><EuiStat title={s.vulnerabilities} description={`CVEs (${s.kev} known exploited)`} titleSize="m"
          titleColor={s.kev ? 'danger' : 'default'} /></EuiFlexItem>
      </EuiFlexGroup>
      {s.short_capture && <><EuiSpacer size="s" /><EuiCallOut size="s" color="warning" iconType="clock"
        title="Short capture: devices that communicate rarely may be missing. Capture 24 hours or more for a complete inventory." /></>}
      {!s.zones_defined && <><EuiSpacer size="s" /><EuiCallOut size="s" iconType="iInCircle"
        title={`No zones defined: Purdue levels are estimated from device roles.${admin ? ' Define zones in Administration.' : ' Ask an administrator to define zones.'}`} /></>}
      {indexNote?.index_error && <><EuiSpacer size="s" /><EuiCallOut size="s" color="warning" iconType="alert"
        title={`Results were not saved to the indexer: ${indexNote.index_error}`} /></>}
      {indexNote && !indexNote.index_error && indexNote.indexed > 0 && <><EuiSpacer size="s" /><EuiText size="xs" color="subdued">
        <p>Saved {indexNote.indexed} documents to netaudit-ot-* in the indexer.</p></EuiText></>}
      <EuiSpacer size="m" />
      <EuiTabs size="s">
        <EuiTab isSelected={sub === 'findings'} onClick={() => setSub('findings')}>Findings ({real.length})</EuiTab>
        <EuiTab isSelected={sub === 'assets'} onClick={() => setSub('assets')}>Assets ({res.assets.length})</EuiTab>
        <EuiTab isSelected={sub === 'map'} onClick={() => setSub('map')}>Communication map</EuiTab>
        <EuiTab isSelected={sub === 'vulns'} onClick={() => setSub('vulns')}>Vulnerabilities ({res.vulnerabilities.length})</EuiTab>
        <EuiTab isSelected={sub === 'activity'} onClick={() => setSub('activity')}>Activity</EuiTab>
      </EuiTabs>
      <EuiSpacer size="m" />
      {sub === 'findings' && <Findings res={res} label={label} onAsset={setOpen} />}
      {sub === 'assets' && <Assets res={res} onOpen={setOpen} />}
      {sub === 'map' && <PurdueMap res={res} onOpen={setOpen} label={label} />}
      {sub === 'vulns' && <Vulns res={res} label={label} />}
      {sub === 'activity' && <Activity res={res} label={label} />}
      {open && byKey[open] && <AssetFlyout a={byKey[open]} res={res} label={label} admin={admin} http={http} toast={toast}
        onClose={() => setOpen(null)} />}
    </EuiPanel>
  );
};

const Findings = ({ res, label, onAsset }: any) => {
  const [sev, setSev] = useState('');
  const [q, setQ] = useState('');
  const list = res.findings.filter((f: any) => (!sev || f.severity === sev) && (!q ||
    `${f.title} ${f.check_id} ${f.evidence.join(' ')}`.toLowerCase().includes(q.toLowerCase())));
  return (
    <>
      <EuiFlexGroup gutterSize="s" responsive={false}>
        <EuiFlexItem grow={false}><EuiSelect compressed value={sev} onChange={(e) => setSev(e.target.value)}
          options={[{ value: '', text: 'All severities' }, ...SEV.map((k) => ({ value: k, text: k }))]} /></EuiFlexItem>
        <EuiFlexItem><EuiFieldText compressed placeholder="Search findings" value={q} onChange={(e) => setQ(e.target.value)} /></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      {!list.length && <EuiText size="s" color="subdued"><p>No findings.</p></EuiText>}
      {list.map((f: any) => (
        <EuiAccordion key={f.id} id={f.id} paddingSize="s" buttonContent={<span><SevBadge s={f.severity} /> {f.title}
          <EuiText size="xs" color="subdued" style={{ display: 'inline', marginLeft: 8 }}>{f.check_id}
            {f.authorized ? ` · authorized (${f.authorized})` : ''} · {f.count}x</EuiText></span>}>
          <EuiText size="s"><p>{f.why}</p></EuiText>
          <EuiSpacer size="xs" />
          <EuiCodeBlock fontSize="s" paddingSize="s" isCopyable overflowHeight={260}>{f.evidence.join('\n')}</EuiCodeBlock>
          <EuiText size="s"><p><strong>What to do:</strong> {f.recommendation}</p></EuiText>
          <EuiText size="xs" color="subdued">
            <p>{f.first ? `${t(f.first)} to ${t(f.last)} UTC · ` : ''}Devices: {f.assets.slice(0, 12).map((k: string, i: number) =>
              <span key={k}>{i ? ', ' : ''}<EuiLink onClick={() => onAsset(k)}>{label(k)}</EuiLink></span>)}
              {f.assets.length > 12 ? ` and ${f.assets.length - 12} more` : ''}</p>
            {f.techniques.length > 0 && <p>MITRE ATT&amp;CK for ICS: {f.techniques.map((x: any, i: number) => <span key={x.id}>
              {i ? ', ' : ''}<EuiLink href={x.url} target="_blank" external>{x.id}</EuiLink> {x.name}</span>)}</p>}
          </EuiText>
          <EuiSpacer size="s" />
        </EuiAccordion>
      ))}
    </>
  );
};

const Assets = ({ res, onOpen }: any) => {
  const roles = Array.from(new Set(res.assets.map((a: any) => a.role))).sort();
  const items = useMemo(() => res.assets.map((a: any) => ({ ...a, zone_label: a.zone || '(none)',
    text: `${a.ip} ${a.mac} ${name(a)} ${a.vendor || ''} ${a.model || ''} ${a.order_number || ''} ${a.firmware || ''}` })), [res]);
  const zones = Array.from(new Set(items.map((a: any) => a.zone_label))).sort();
  return (
    <EuiInMemoryTable items={items} itemId="key" pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100, 500] }}
      sorting search={{ box: { incremental: true, placeholder: 'Search address, name, vendor, model, firmware' },
        filters: [
          { type: 'field_value_selection', field: 'role', name: 'Role', multiSelect: 'or',
            options: roles.map((r: any) => ({ value: r, name: r })) },
          { type: 'field_value_selection', field: 'kind', name: 'Kind', multiSelect: 'or',
            options: ['ot', 'it', 'network', 'external', 'unknown'].map((k) => ({ value: k, name: k })) },
          { type: 'field_value_selection', field: 'zone_label', name: 'Zone', multiSelect: 'or',
            options: zones.map((z: any) => ({ value: z, name: z })) },
        ] }}
      columns={[
        { field: 'ip', name: 'Address', sortable: true, render: (v: string, a: any) => <EuiLink onClick={() => onOpen(a.key)}>{addr(a)}</EuiLink> },
        { field: 'name', name: 'Name', render: (v: string, a: any) => name(a) },
        { field: 'vendor', name: 'Vendor', sortable: true, truncateText: true },
        { field: 'model', name: 'Model', render: (v: string, a: any) => v || a.order_number || '' , truncateText: true },
        { field: 'firmware', name: 'Firmware', width: '90px' },
        { field: 'role', name: 'Role', sortable: true },
        { field: 'zone', name: 'Zone / level', render: (v: string, a: any) => `${v || '-'}${a.level ? ` / L${a.level}` : ''}${a.level_source === 'estimated' ? ' (est.)' : ''}` },
        { field: 'serves', name: 'Serves', render: (v: any[]) => v.map((x) => x.protocol).join(', '), truncateText: true },
        { field: 'risk', name: 'Risk', sortable: true, width: '80px', render: (v: string) => v && v !== 'none' ? <SevBadge s={v} /> : '' },
        { field: 'vulnerability_count', name: 'CVEs', sortable: true, width: '60px' },
      ]} />
  );
};

const AssetFlyout = ({ a, res, label, admin, http, toast, onClose }: any) => {
  const findings = res.findings.filter((f: any) => f.assets.includes(a.key));
  const vulns = res.vulnerabilities.filter((v: any) => v.asset === a.key);
  const edges = res.edges.filter((e: any) => e.src === a.key || e.dst === a.key).slice(0, 200);
  const acts = res.activities.filter((x: any) => (x.client === a.key || x.server === a.key) && !x.quiet).slice(0, 100);
  const [ov, setOv] = useState<any>({});
  const [busy, setBusy] = useState(false);
  const saveOverride = async () => {
    setBusy(true);
    try {
      const cur = (await http.get(`${API}/settings`)).settings;
      const overrides = { ...(cur.asset_overrides || {}) };
      overrides[a.key] = { ...(overrides[a.key] || {}), ...Object.fromEntries(Object.entries(ov).filter(([, v]) => v)) };
      await http.post(`${API}/settings`, { body: JSON.stringify({ settings: { ...cur, asset_overrides: overrides } }) });
      toast.addSuccess('Saved. It applies to the next analysis.');
    } catch (e) {
      toast.addDanger(errMsg(e));
    }
    setBusy(false);
  };
  return (
    <EuiFlyout onClose={onClose} size="l" ownFocus>
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="m"><h2>{addr(a)}{name(a) ? ` - ${name(a)}` : ''}</h2></EuiTitle>
        <EuiText size="s" color="subdued"><p>{a.role} &middot; {a.vendor || 'unknown vendor'} {a.model || ''}
          {a.firmware ? ` · firmware ${a.firmware}` : ''}{a.zone ? ` · zone ${a.zone}` : ''}{a.level ? ` · level ${a.level}${a.level_source === 'estimated' ? ' (estimated)' : ''}` : ''}</p></EuiText>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <EuiTitle size="xs"><h3>Identity</h3></EuiTitle>
        <EuiBasicTable items={Object.entries(a.identity).map(([k, v]: any) => ({ k, ...v }))} columns={[
          { field: 'k', name: 'Attribute', width: '170px', render: (k: string) => k.replace(/_/g, ' ') },
          { field: 'value', name: 'Value' },
          { field: 'sources', name: 'Seen in', render: (x: string[]) => x.join(', ') },
          { field: 'confidence', name: 'Confidence', width: '90px', render: (c: number) => `${c}/5` },
        ]} />
        {Object.keys(a.observed_values || {}).length > 0 && <EuiCallOut size="s" color="warning" title="Different values were reported"
          iconType="alert"><p>{Object.entries(a.observed_values).map(([k, v]: any) => `${k}: ${v.join(' / ')}`).join('; ')}</p></EuiCallOut>}
        <EuiSpacer size="m" />
        <EuiDescriptionList compressed type="column" listItems={[
          { title: 'Addresses', description: [...a.ips, ...a.macs].join(', ') || '-' },
          { title: 'MAC maker', description: a.mac_vendor || '-' },
          { title: 'VLANs', description: (a.vlans || []).join(', ') || '-' },
          { title: 'Seen', description: `${t(a.first_seen)} to ${t(a.last_seen)} UTC` },
          { title: 'Serves', description: a.serves.map((x: any) => `${x.protocol} (${x.ports.join(', ')})`).join('; ') || '-' },
          { title: 'Uses', description: a.uses.join(', ') || '-' },
          { title: 'Role evidence', description: a.roles.map((r: any) => `${r.role}: ${r.reasons.join('; ')}`).join(' | ') || '-' },
          ...(a.modbus_units ? [{ title: 'Modbus units', description: a.modbus_units.join(', ') }] : []),
          ...Object.entries(a.notes || {}).map(([k, v]: any) => ({ title: k.replace(/_/g, ' '), description: v.join(', ') })),
        ]} />
        {findings.length > 0 && <><EuiSpacer size="m" /><EuiTitle size="xs"><h3>Findings</h3></EuiTitle>
          {findings.map((f: any) => <EuiText size="s" key={f.id}><p><SevBadge s={f.severity} /> {f.title}</p></EuiText>)}</>}
        {vulns.length > 0 && <><EuiSpacer size="m" /><EuiTitle size="xs"><h3>Vulnerabilities</h3></EuiTitle>
          <EuiBasicTable items={vulns} columns={[
            { field: 'id', name: 'CVE', render: (id: string, v: any) => <EuiLink href={v.nvd} target="_blank" external>{id}</EuiLink> },
            { field: 'score', name: 'CVSS', width: '60px' }, { field: 'kev', name: 'KEV', width: '50px', render: (k: boolean) => (k ? 'yes' : '') },
            { field: 'priority', name: 'Priority' }, { field: 'fixed_in', name: 'Fixed in' }, { field: 'confidence', name: 'Match' },
          ]} /></>}
        <EuiSpacer size="m" />
        <EuiTitle size="xs"><h3>Conversations</h3></EuiTitle>
        <EuiBasicTable items={edges} columns={[
          { field: 'src', name: 'From', render: (k: string) => label(k) }, { field: 'dst', name: 'To', render: (k: string) => label(k) },
          { field: 'protocol', name: 'Protocol' }, { field: 'packets', name: 'Packets', width: '80px' },
        ]} />
        {acts.length > 0 && <><EuiSpacer size="m" /><EuiTitle size="xs"><h3>Activity</h3></EuiTitle>
          <EuiBasicTable items={acts} columns={[
            { field: 'client', name: 'From', render: (k: string) => label(k) }, { field: 'server', name: 'To', render: (k: string) => label(k) },
            { field: 'kind', name: 'Kind', render: (k: string) => k.replace(/_/g, ' ') },
            { field: 'details', name: 'What', render: (d: any[]) => d.slice(0, 3).map((x) => `${x.detail} x${x.count}`).join('; ') },
          ]} /></>}
        {admin && <>
          <EuiHorizontalRule />
          <EuiTitle size="xs"><h3>Administrator overrides (apply to the next analysis)</h3></EuiTitle>
          <EuiSpacer size="s" />
          <EuiFlexGroup wrap>
            <EuiFlexItem><EuiFormRow label="Name"><EuiFieldText compressed onChange={(e) => setOv({ ...ov, name: e.target.value })} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="Role"><EuiSelect compressed hasNoInitialSelection onChange={(e) => setOv({ ...ov, role: e.target.value })}
              options={ROLES.map((r) => ({ value: r, text: r }))} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="Owner"><EuiFieldText compressed onChange={(e) => setOv({ ...ov, owner: e.target.value })} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="NVD product (vendor:product)" helpText="Used to check firmware CVEs when automatic matching fails">
              <EuiFieldText compressed placeholder="siemens:simatic_s7-1500_cpu_firmware" onChange={(e) => setOv({ ...ov, cpe: e.target.value })} /></EuiFormRow></EuiFlexItem>
          </EuiFlexGroup>
          <EuiButton size="s" onClick={saveOverride} isLoading={busy}>Save overrides</EuiButton>
        </>}
      </EuiFlyoutBody>
    </EuiFlyout>
  );
};

// Purdue-model drawing: one band per level, devices grouped by zone (or role), industrial flows drawn
const PurdueMap = ({ res, onOpen, label }: any) => {
  const [all, setAll] = useState(false);
  const [hover, setHover] = useState<string | null>(null);
  const assets = res.assets.filter((a: any) => a.kind !== 'external' || all);
  const traffic: Record<string, number> = {};
  for (const e of res.edges) {
    traffic[e.src] = (traffic[e.src] || 0) + e.bytes;
    traffic[e.dst] = (traffic[e.dst] || 0) + e.bytes;
  }
  const shown = assets.filter((a: any) => a.kind === 'ot' || a.kind === 'network' || all || a.level)
    .sort((x: any, y: any) => (traffic[y.key] || 0) - (traffic[x.key] || 0)).slice(0, 160);
  const keys = new Set(shown.map((a: any) => a.key));
  const bands = [...LEVELS, ''];
  const W = 1100, bandH = 92, nodeW = 118, gap = 8, left = 170;
  const pos: Record<string, { x: number; y: number }> = {};
  const rows = bands.map((lvl) => shown.filter((a: any) => (a.level || '') === lvl)
    .sort((x: any, y: any) => `${x.zone}${x.role}${x.ip}`.localeCompare(`${y.zone}${y.role}${y.ip}`)));
  const used = rows.map((r, i) => ({ r, lvl: bands[i] })).filter((x) => x.r.length);
  let y = 10;
  const bandsOut: any[] = [];
  for (const { r, lvl } of used) {
    const perRow = Math.max(1, Math.floor((W - left - 10) / (nodeW + gap)));
    const lines = Math.ceil(r.length / perRow);
    const h = Math.max(bandH, lines * 44 + 20);
    bandsOut.push({ lvl, y, h });
    r.forEach((a: any, i: number) => {
      pos[a.key] = { x: left + (i % perRow) * (nodeW + gap), y: y + 14 + Math.floor(i / perRow) * 44 };
    });
    y += h + 6;
  }
  const edges = res.edges.filter((e: any) => keys.has(e.src) && keys.has(e.dst) && (e.ot || all)).slice(0, 1500);
  const color = (a: any) => ({ ot: '#006bb4', network: '#69707d', it: '#9170b8', external: '#bd271e' } as any)[a.kind] || '#98a2b3';
  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem grow={false}><EuiSwitch compressed label="Include IT devices, external addresses and non-industrial traffic"
          checked={all} onChange={(e) => setAll(e.target.checked)} /></EuiFlexItem>
        <EuiFlexItem><EuiText size="xs" color="subdued"><p>{shown.length} devices, {edges.length} flows shown
          {assets.length > shown.length ? ` (busiest ${shown.length} of ${assets.length})` : ''}. Blue: OT, purple: IT,
          grey: network, red: external. Click a device for details.</p></EuiText></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <div style={{ overflowX: 'auto' }}>
        <svg width={W} height={y + 10} style={{ fontFamily: 'Inter, sans-serif', fontSize: 11 }}>
          {bandsOut.map((b) => <g key={b.lvl}>
            <rect x={0} y={b.y} width={W} height={b.h} fill={b.lvl === '' ? '#fafbfd' : '#f5f7fa'} stroke="#d3dae6" />
            <text x={10} y={b.y + 20} fontWeight={600} fill="#343741">{LEVEL_NAME[b.lvl]}</text>
          </g>)}
          {edges.map((e: any, i: number) => {
            const a = pos[e.src], b = pos[e.dst];
            const hot = hover && (e.src === hover || e.dst === hover);
            return <line key={i} x1={a.x + nodeW / 2} y1={a.y + 15} x2={b.x + nodeW / 2} y2={b.y + 15}
              stroke={e.ot ? '#006bb4' : '#b0b6c0'} strokeOpacity={hover ? (hot ? 0.9 : 0.06) : 0.35}
              strokeWidth={hot ? 2 : 1}><title>{`${e.protocol}: ${e.packets} packets`}</title></line>;
          })}
          {shown.map((a: any) => {
            const p = pos[a.key];
            if (!p) return null;
            return <g key={a.key} transform={`translate(${p.x},${p.y})`} style={{ cursor: 'pointer' }}
              onMouseEnter={() => setHover(a.key)} onMouseLeave={() => setHover(null)} onClick={() => onOpen(a.key)}>
              <rect width={nodeW} height={30} rx={4} fill="#fff" stroke={a.risk && a.risk !== 'none' ? SEV_COLOR[a.risk] : color(a)}
                strokeWidth={a.risk && a.risk !== 'none' && a.risk !== 'info' ? 2.5 : 1.2} />
              <rect width={5} height={30} rx={2} fill={color(a)} />
              <text x={10} y={13} fontWeight={600} fill="#1a1c21">{(name(a) || addr(a)).slice(0, 17)}</text>
              <text x={10} y={25} fill="#69707d">{(a.role === 'Unknown' ? (a.vendor || '') : a.role).slice(0, 19)}</text>
              <title>{`${addr(a)} ${name(a)}\n${a.vendor || ''} ${a.model || ''} ${a.firmware || ''}\n${a.role}${a.zone ? `, zone ${a.zone}` : ''}`}</title>
            </g>;
          })}
        </svg>
      </div>
      <EuiSpacer size="m" />
      <EuiTitle size="xs"><h3>Industrial conversations</h3></EuiTitle>
      <EuiInMemoryTable items={res.edges.filter((e: any) => e.ot)} pagination sorting search={{ box: { incremental: true } }}
        columns={[
          { field: 'src', name: 'Client', render: (k: string) => label(k) },
          { field: 'dst', name: 'Server', render: (k: string) => label(k) },
          { field: 'protocol', name: 'Protocol', sortable: true },
          { field: 'src_zone', name: 'Zones', render: (z: string, e: any) => `${z || '-'} -> ${e.dst_zone || '-'}` },
          { field: 'packets', name: 'Packets', sortable: true },
          { field: 'last', name: 'Last seen (UTC)', render: (v: number) => t(v) },
        ]} />
    </>
  );
};

const Vulns = ({ res, label }: any) => (
  <>
    {res.vulnerabilities.length === 0 && <EuiCallOut size="s" iconType="iInCircle" title="No firmware vulnerabilities were matched">
      <p>A device is checked when its vendor, model and firmware are known from protocol identification. Administrators can
        set the NVD product for a device in its details.</p></EuiCallOut>}
    <EuiInMemoryTable items={res.vulnerabilities} pagination sorting search={{ box: { incremental: true } }} columns={[
      { field: 'asset', name: 'Device', render: (k: string) => label(k) },
      { field: 'id', name: 'CVE', sortable: true, render: (id: string, v: any) => <EuiLink href={v.nvd} target="_blank" external>{id}</EuiLink> },
      { field: 'score', name: 'CVSS', sortable: true, width: '70px' },
      { field: 'kev', name: 'KEV', sortable: true, width: '60px', render: (k: boolean) => (k ? <EuiBadge color="danger">KEV</EuiBadge> : '') },
      { field: 'epss', name: 'EPSS', width: '70px', render: (e: number) => (e != null ? `${(e * 100).toFixed(1)}%` : '') },
      { field: 'priority', name: 'Priority', sortable: true },
      { field: 'fixed_in', name: 'Fixed in' },
      { field: 'confidence', name: 'Match', width: '110px' },
      { field: 'ics_advisories', name: 'CISA ICS advisory', render: (l: string[]) => (l || []).map((u) =>
        <EuiLink key={u} href={u} target="_blank" external>{u.split('/').pop()}</EuiLink>) },
    ]} />
    {(res.vulnerability_notes || []).length > 0 && <><EuiSpacer size="s" /><EuiText size="xs" color="subdued">
      {res.vulnerability_notes.slice(0, 40).map((n: any, i: number) => <p key={i}>{label(n.asset)}: {n.note}</p>)}</EuiText></>}
  </>
);

const Activity = ({ res, label }: any) => {
  const [allActs, setAllActs] = useState(false);
  const items = res.activities.filter((a: any) => allActs || (!a.quiet && CHANGE_KINDS.includes(a.kind)));
  return (
    <>
      <EuiSwitch compressed label="Show all activity (reads, sessions, discovery)" checked={allActs} onChange={(e) => setAllActs(e.target.checked)} />
      <EuiSpacer size="s" />
      <EuiInMemoryTable items={items} pagination sorting search={{ box: { incremental: true } }} columns={[
        { field: 'first', name: 'First (UTC)', sortable: true, render: (v: number) => t(v), width: '150px' },
        { field: 'client', name: 'From', render: (k: string) => label(k) },
        { field: 'server', name: 'To', render: (k: string) => label(k) },
        { field: 'protocol', name: 'Protocol', sortable: true, width: '100px' },
        { field: 'kind', name: 'Kind', sortable: true, render: (k: string) => k.replace(/_/g, ' '), width: '130px' },
        { field: 'count', name: 'Count', sortable: true, width: '70px' },
        { field: 'details', name: 'What', render: (d: any[]) => d.slice(0, 4).map((x) => `${x.detail} x${x.count}`).join('; ') },
      ]} />
    </>
  );
};

// --------------------------------------------------------------------------------------------
const lines = (v: string) => v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

const Admin = ({ http, toast, jobs, status, onSaved }: any) => {
  const [s, setS] = useState<any>(null);
  const [checks, setChecks] = useState<any[]>([]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [changes, setChanges] = useState<any[]>([]);
  const [baseline, setBaseline] = useState<any>(null);
  const [baseJob, setBaseJob] = useState('');
  const load = useCallback(async () => {
    try {
      const r = await http.get(`${API}/settings`);
      setS(r.settings);
      setChecks(r.checks || []);
      setChanges((await http.get(`${API}/changes`)).changes || []);
      setBaseline((await http.get(`${API}/baseline`)).baseline);
    } catch (e) {
      setErr(errMsg(e));
    }
  }, [http]);
  useEffect(() => { load(); }, [load]);
  if (!s) return err ? <EuiCallOut color="danger" title={err} /> : <EuiLoadingSpinner />;
  const set = (k: string, v: any) => setS({ ...s, [k]: v });
  const save = async () => {
    setBusy(true);
    setErr('');
    try {
      setS((await http.post(`${API}/settings`, { body: JSON.stringify({ settings: s }) })).settings);
      toast.addSuccess('Settings saved. They apply to analyses started from now on.');
      load();
      onSaved();
    } catch (e) {
      setErr(errMsg(e));
    }
    setBusy(false);
  };
  const doBaseline = async (mode: string) => {
    try {
      if (mode === 'clear') await http.post(`${API}/baseline/clear`, { body: '{}' });
      else await http.post(`${API}/baseline`, { body: JSON.stringify({ job: baseJob, mode }) });
      toast.addSuccess('Baseline updated');
      load();
      onSaved();
    } catch (e) {
      toast.addDanger(errMsg(e));
    }
  };
  const zone = (i: number, k: string, v: any) => set('zones', s.zones.map((z: any, j: number) => (i === j ? { ...z, [k]: v } : z)));
  const auth = (i: number, k: string, v: any) => set('authorized', s.authorized.map((z: any, j: number) => (i === j ? { ...z, [k]: v } : z)));
  const done = jobs.filter((j: any) => j.status === 'done');
  return (
    <>
      {err && <><EuiCallOut color="danger" iconType="alert" title="Settings not saved">{err}</EuiCallOut><EuiSpacer size="s" /></>}
      <EuiFlexGroup justifyContent="flexEnd"><EuiFlexItem grow={false}>
        <EuiButton fill iconType="save" onClick={save} isLoading={busy}>Save settings</EuiButton></EuiFlexItem></EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m">
        <EuiTitle size="s"><h3>Zones and Purdue levels</h3></EuiTitle>
        <EuiText size="s" color="subdued"><p>Devices are placed in the most specific zone whose networks contain their
          address (or whose VLAN they use). Zone levels drive the segmentation findings and the communication map.</p></EuiText>
        <EuiSpacer size="s" />
        {s.zones.map((z: any, i: number) => (
          <EuiFlexGroup key={i} gutterSize="s" alignItems="flexEnd" wrap>
            <EuiFlexItem><EuiFormRow label="Zone" display="rowCompressed"><EuiFieldText compressed value={z.name} onChange={(e) => zone(i, 'name', e.target.value)} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="Site" display="rowCompressed"><EuiSelect compressed value={z.site} hasNoInitialSelection
              options={[{ value: '', text: '-' }, ...s.sites.map((x: any) => ({ value: x.name, text: x.name }))]} onChange={(e) => zone(i, 'site', e.target.value)} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="Purdue level" display="rowCompressed"><EuiSelect compressed value={z.level}
              options={LEVELS.slice().reverse().map((l) => ({ value: l, text: LEVEL_NAME[l] }))} onChange={(e) => zone(i, 'level', e.target.value)} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem grow={2}><EuiFormRow label="Networks" display="rowCompressed"><EuiFieldText compressed placeholder="10.10.1.0/24, 10.10.2.5"
              value={(z.cidrs || []).join(', ')} onChange={(e) => zone(i, 'cidrs', lines(e.target.value))} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="VLANs" display="rowCompressed"><EuiFieldText compressed value={(z.vlans || []).join(', ')}
              onChange={(e) => zone(i, 'vlans', lines(e.target.value))} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="Criticality" display="rowCompressed"><EuiSelect compressed value={z.criticality}
              options={[{ value: '', text: '-' }, { value: 'high', text: 'high' }, { value: 'medium', text: 'medium' }, { value: 'low', text: 'low' }]}
              onChange={(e) => zone(i, 'criticality', e.target.value)} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButtonIcon iconType="trash" color="danger" aria-label="Remove zone"
              onClick={() => set('zones', s.zones.filter((_: any, j: number) => j !== i))} /></EuiFlexItem>
          </EuiFlexGroup>
        ))}
        <EuiSpacer size="s" />
        <EuiButtonEmpty iconType="plusInCircle" size="s" onClick={() => set('zones', [...s.zones,
          { name: '', site: '', level: '1', cidrs: [], vlans: [], criticality: '' }])}>Add zone</EuiButtonEmpty>
        <EuiSpacer size="m" />
        <EuiFlexGroup>
          <EuiFlexItem><EuiFormRow label="Sites" helpText="Comma-separated site names to group zones" display="rowCompressed">
            <EuiFieldText compressed value={s.sites.map((x: any) => x.name).join(', ')}
              onChange={(e) => set('sites', e.target.value.split(',').map((x) => x.trim()).filter(Boolean).map((n) => ({ name: n })))} /></EuiFormRow></EuiFlexItem>
          <EuiFlexItem><EuiFormRow label="Internal address ranges" helpText="Public-looking ranges used inside the plant (not the internet)" display="rowCompressed">
            <EuiFieldText compressed value={s.internal_ranges.join(', ')} onChange={(e) => set('internal_ranges', lines(e.target.value))} /></EuiFormRow></EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m">
        <EuiTitle size="s"><h3>Authorized masters and engineering workstations</h3></EuiTitle>
        <EuiText size="s" color="subdued"><p>Control commands from any other host are reported as findings; changes by these
          hosts are still listed, marked as authorized.</p></EuiText>
        <EuiSpacer size="s" />
        {s.authorized.map((a: any, i: number) => (
          <EuiFlexGroup key={i} gutterSize="s" alignItems="flexStart" wrap>
            <EuiFlexItem grow={false} style={{ width: 200 }}><EuiFormRow label="Host or network" display="rowCompressed">
              <EuiFieldText compressed value={a.cidr} onChange={(e) => auth(i, 'cidr', e.target.value)} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem grow={false} style={{ width: 200 }}><EuiFormRow label="Label" display="rowCompressed">
              <EuiFieldText compressed value={a.label} onChange={(e) => auth(i, 'label', e.target.value)} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem><EuiFormRow label="Allowed" display="rowCompressed"><EuiCheckboxGroup compressed
              options={Object.entries(ACTIONS).map(([id, label]) => ({ id: `${i}-${id}`, label }))}
              idToSelectedMap={Object.fromEntries((a.actions || []).map((x: string) => [`${i}-${x}`, true]))}
              onChange={(id: string) => {
                const act = id.split('-').slice(1).join('-');
                auth(i, 'actions', a.actions.includes(act) ? a.actions.filter((x: string) => x !== act) : [...a.actions, act]);
              }} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButtonIcon iconType="trash" color="danger" aria-label="Remove"
              onClick={() => set('authorized', s.authorized.filter((_: any, j: number) => j !== i))} /></EuiFlexItem>
          </EuiFlexGroup>
        ))}
        <EuiButtonEmpty iconType="plusInCircle" size="s" onClick={() => set('authorized', [...s.authorized,
          { cidr: '', label: '', actions: ['write'] }])}>Add authorized host</EuiButtonEmpty>
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m">
        <EuiTitle size="s"><h3>Baseline</h3></EuiTitle>
        <EuiText size="s" color="subdued"><p>{baseline ? `${baseline.devices} devices and ${baseline.paths} OT communication paths,
          updated ${t(baseline.updated)} UTC by ${baseline.by}.` : 'No baseline yet.'} New devices, new OT paths and changed
          firmware, model, serial or MAC addresses are reported against it.</p></EuiText>
        <EuiSpacer size="s" />
        <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
          <EuiFlexItem grow={false} style={{ minWidth: 360 }}><EuiSelect compressed hasNoInitialSelection value={baseJob}
            onChange={(e) => setBaseJob(e.target.value)} options={done.map((j: any) => ({ value: j.id,
              text: `${t(j.created)} - ${j.note || j.files.map((f: any) => f.name).join(', ')} (${j.summary?.assets} devices)` }))} /></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton size="s" isDisabled={!baseJob} onClick={() => doBaseline('replace')}>Set baseline from this analysis</EuiButton></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton size="s" isDisabled={!baseJob} onClick={() => doBaseline('merge')}>Add to baseline</EuiButton></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButtonEmpty size="s" color="danger" isDisabled={!baseline} onClick={() => doBaseline('clear')}>Clear baseline</EuiButtonEmpty></EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m">
        <EuiTitle size="s"><h3>Checks</h3></EuiTitle>
        <EuiSpacer size="s" />
        <EuiBasicTable items={checks.map(([id, title]: any) => ({ id, title }))} columns={[
          { field: 'id', name: 'Check', width: '130px' }, { field: 'title', name: 'Description' },
          { name: 'Enabled', width: '90px', render: (c: any) => <EuiSwitch compressed showLabel={false} label="Enabled"
            checked={!s.disabled_checks.includes(c.id)} onChange={(e) => set('disabled_checks', e.target.checked
              ? s.disabled_checks.filter((x: string) => x !== c.id) : [...s.disabled_checks, c.id])} /> },
          { name: 'Severity', width: '150px', render: (c: any) => <EuiSelect compressed value={s.severity_overrides[c.id] || ''}
            options={[{ value: '', text: 'default' }, ...SEV.map((x) => ({ value: x, text: x }))]}
            onChange={(e) => { const o = { ...s.severity_overrides }; if (e.target.value) o[c.id] = e.target.value; else delete o[c.id]; set('severity_overrides', o); }} /> },
        ]} />
        <EuiSpacer size="m" />
        <EuiFlexGroup wrap>
          {Object.entries({ scan_hosts: 'Scan: hosts per port', scan_ports: 'Scan: ports per host',
            discovery_targets: 'Discovery: devices per source', modbus_exceptions: 'Protocol errors per host' }).map(([k, l]) =>
            <EuiFlexItem key={k}><EuiFormRow label={l} display="rowCompressed"><EuiFieldNumber compressed min={1} value={s.thresholds[k]}
              onChange={(e) => set('thresholds', { ...s.thresholds, [k]: Number(e.target.value) })} /></EuiFormRow></EuiFlexItem>)}
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m">
        <EuiTitle size="s"><h3>Protocols on non-standard ports</h3></EuiTitle>
        <EuiSpacer size="s" />
        <EuiFlexGroup wrap>
          {Object.entries(PORT_PROTOS).map(([k, l]) => <EuiFlexItem key={k} style={{ minWidth: 200 }}><EuiFormRow label={l} display="rowCompressed">
            <EuiFieldText compressed placeholder="ports" value={(s.custom_ports[k] || []).join(', ')}
              onChange={(e) => set('custom_ports', { ...s.custom_ports, [k]: lines(e.target.value) })} /></EuiFormRow></EuiFlexItem>)}
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m">
        <EuiTitle size="s"><h3>Analysis and storage</h3></EuiTitle>
        <EuiSpacer size="s" />
        <EuiFlexGroup wrap>
          <EuiFlexItem><EuiSwitch label="Check firmware against NVD, CISA KEV and EPSS" checked={s.vulnerability_check}
            onChange={(e) => set('vulnerability_check', e.target.checked)} /></EuiFlexItem>
          <EuiFlexItem><EuiSwitch label="Keep uploaded captures after analysis" checked={s.keep_pcaps}
            onChange={(e) => set('keep_pcaps', e.target.checked)} /></EuiFlexItem>
        </EuiFlexGroup>
        {s.keep_pcaps && <EuiText size="xs" color="danger"><p>Captures contain everything that crossed the network, including any
          clear-text passwords. Keep them only if your policy allows it.</p></EuiText>}
        <EuiSpacer size="s" />
        <EuiFlexGroup wrap>
          <EuiFlexItem><EuiFormRow label="Largest capture (MB)" helpText="The dashboard also limits uploads (netaudit.ot.maxPcapMb)" display="rowCompressed">
            <EuiFieldNumber compressed value={s.max_pcap_mb} onChange={(e) => set('max_pcap_mb', Number(e.target.value))} /></EuiFormRow></EuiFlexItem>
          <EuiFlexItem><EuiFormRow label="Keep results (days)" display="rowCompressed"><EuiFieldNumber compressed value={s.retention_days}
            onChange={(e) => set('retention_days', Number(e.target.value))} /></EuiFormRow></EuiFlexItem>
          <EuiFlexItem><EuiFormRow label="Analyses at the same time" display="rowCompressed"><EuiFieldNumber compressed min={1} max={4}
            value={s.max_parallel_jobs} onChange={(e) => set('max_parallel_jobs', Number(e.target.value))} /></EuiFormRow></EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel paddingSize="m">
        <EuiTitle size="s"><h3>Change log</h3></EuiTitle>
        <EuiSpacer size="s" />
        <EuiBasicTable items={changes.slice(0, 100)} noItemsMessage="No administrator changes yet" columns={[
          { field: 'time', name: 'When (UTC)', render: (v: number) => t(v), width: '170px' },
          { field: 'user', name: 'Who', width: '140px' }, { field: 'action', name: 'What', width: '100px' },
          { field: 'summary', name: 'Details' },
        ]} />
      </EuiPanel>
    </>
  );
};
