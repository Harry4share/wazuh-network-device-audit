import http from 'http';
import { Readable } from 'stream';
import { schema } from '@osd/config-schema';
import { IRouter, Logger, RequestHandlerContext } from '../../../../src/core/server';
import { NetauditConfig } from '..';

// OT asset discovery: passive analysis of uploaded captures by the engine's /api/ot/ endpoints.
// The plugin decides who is an administrator (Wazuh roles in netaudit.ot.adminRoles) and tells the
// engine in X-Netaudit-Role; administrator routes are refused here first.

const BODY = schema.object({}, { unknowns: 'allow' });
const ID = schema.object({ id: schema.string({ validate: (v) => (/^[0-9a-f]{12}$/.test(v) ? undefined : 'bad id') }) });
const REPORTS: Record<string, { type: string; ext: string }> = {
  pdf: { type: 'application/pdf', ext: 'pdf' },
  xlsx: { type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ext: 'xlsx' },
  html: { type: 'text/html; charset=utf-8', ext: 'html' },
};

class EngineError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

interface Who {
  user: string;
  admin: boolean;
}

export function defineOtRoutes(router: IRouter, conf: NetauditConfig, tokenFor: () => string, logger: Logger) {
  const base = new URL(conf.engineUrl);
  const prefix = conf.indexPrefix;

  async function who(ctx: RequestHandlerContext): Promise<Who> {
    try {
      const res: any = await ctx.core.opensearch.client.asCurrentUser.transport.request({
        method: 'GET', path: '/_plugins/_security/api/account',
      });
      const b = res.body || {};
      const roles = new Set<string>([...(b.roles || []), ...(b.backend_roles || [])]);
      return { user: String(b.user_name || 'wazuh-dashboard'), admin: conf.ot.adminRoles.some((r) => roles.has(r)) };
    } catch (e) {
      return { user: 'wazuh-dashboard', admin: false };
    }
  }

  function call(path: string, w: Who, opts: { method?: string; json?: unknown; stream?: Readable; length?: number;
    binary?: boolean } = {}): Promise<any> {
    const token = tokenFor();
    if (!token) {
      return Promise.reject(new EngineError(503, `The netaudit engine is not configured: create ${conf.engineTokenFile} ` +
        '(run scripts/install-engine.sh, see docs/INSTALL.md).'));
    }
    const payload = opts.json === undefined ? undefined : Buffer.from(JSON.stringify(opts.json));
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`, 'X-Netaudit-User': w.user, 'X-Netaudit-Role': w.admin ? 'admin' : 'analyst',
    };
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(payload.length);
    } else if (opts.stream) {
      headers['Content-Type'] = 'application/octet-stream';
      headers['Content-Length'] = String(opts.length || 0);
    }
    return new Promise((resolve, reject) => {
      const req = http.request({
        host: base.hostname, port: base.port || 80, path, headers,
        method: opts.method || (payload || opts.stream ? 'POST' : 'GET'), timeout: 3_600_000,
      }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const status = res.statusCode || 500;
          if (status >= 400) {
            let msg = res.statusMessage || 'engine error';
            try {
              msg = JSON.parse(buf.toString()).error || msg;
            } catch (e) { /* not JSON */ }
            return reject(new EngineError(status === 401 ? 502 : status,
              status === 401 ? 'The netaudit engine rejected the API token' : msg));
          }
          if (opts.binary) return resolve(buf);
          try {
            resolve(JSON.parse(buf.toString() || '{}'));
          } catch (e) {
            reject(new EngineError(502, 'The netaudit engine returned an unreadable answer'));
          }
        });
      });
      req.on('error', (e: any) => reject(new EngineError(502,
        `Cannot reach the netaudit engine at ${conf.engineUrl}: ${e?.code || e.message}`)));
      req.on('timeout', () => req.destroy(new Error('timeout')));
      if (payload) {
        req.end(payload);
      } else if (opts.stream) {
        opts.stream.on('error', (e) => req.destroy(e));
        opts.stream.pipe(req);
      } else {
        req.end();
      }
    });
  }

  const fail = (response: any, e: any) => {
    if (e instanceof EngineError) {
      return response.customError({ statusCode: e.status, body: { message: e.message } });
    }
    logger.error(`netaudit ot: ${e?.stack || e}`);
    return response.customError({ statusCode: 500, body: { message: String(e?.message || e) } });
  };
  const forbidden = (response: any) =>
    response.forbidden({ body: { message: `Only users with one of these roles can do this: ${conf.ot.adminRoles.join(', ')}` } });

  // ---- results to the Wazuh indexer, as the signed-in user ------------------------------
  async function store(ctx: RequestHandlerContext, w: Who, res: any) {
    if (!conf.storeResults) return { indexed: 0 };
    const at = new Date((res.created || Date.now() / 1000) * 1000).toISOString();
    const iso = (t: number | null) => (t ? new Date(t * 1000).toISOString() : undefined);
    const byKey: Record<string, any> = {};
    const ops: any[] = [];
    const assetDoc = (a: any) => ({
      key: a.key, ip: a.ip || undefined, mac: a.mac || undefined, mac_vendor: a.mac_vendor || undefined,
      name: a.name || a.hostname || undefined, vendor: a.vendor, model: a.model, order_number: a.order_number,
      firmware: a.firmware, serial: a.serial, os: a.os, role: a.role, kind: a.kind, zone: a.zone || undefined,
      site: a.site || undefined, level: a.level || undefined, level_source: a.level_source || undefined,
      serves: (a.serves || []).map((s: any) => s.protocol), uses: a.uses || [], vlans: a.vlans || [],
      risk: a.risk, findings: a.finding_count || 0, vulnerabilities: a.vulnerability_count || 0,
      exploited: a.kev_count || 0, first_seen: iso(a.first_seen), last_seen: iso(a.last_seen),
      packets_sent: a.packets_sent, packets_received: a.packets_received, public: !!a.public,
    });
    for (const a of res.assets || []) {
      byKey[a.key] = a;
      if (a.kind === 'external') continue;
      ops.push({ index: { _index: `${prefix}-ot-assets` } },
        { '@timestamp': at, analysis_id: res.id, user: w.user, asset: assetDoc(a) });
    }
    const label = (k: string) => {
      const a = byKey[k];
      return a ? { key: k, ip: a.ip || undefined, name: a.name || a.hostname || undefined, role: a.role } : { key: k };
    };
    for (const f of res.findings || []) {
      ops.push({ index: { _index: `${prefix}-ot-findings` } }, {
        '@timestamp': iso(f.last) || at, analysis_id: res.id, user: w.user, assets: (f.assets || []).slice(0, 50).map(label),
        finding: { id: f.id, check_id: f.check_id, severity: f.severity, title: f.title, protocol: f.protocol,
          count: f.count, first: iso(f.first), last: iso(f.last), authorized: f.authorized || undefined,
          techniques: (f.techniques || []).map((t: any) => t.id), technique_names: (f.techniques || []).map((t: any) => t.name),
          evidence: (f.evidence || []).join('\n').slice(0, 4000), why: f.why, recommendation: f.recommendation },
      });
    }
    for (const v of res.vulnerabilities || []) {
      ops.push({ index: { _index: `${prefix}-ot-findings` } }, {
        '@timestamp': at, analysis_id: res.id, user: w.user, assets: [label(v.asset)],
        vulnerability: { id: v.id, score: v.score, severity: v.severity, priority: v.priority, kev: !!v.kev, epss: v.epss,
          fixed_in: v.fixed_in, firmware: v.firmware, confidence: v.confidence, cpe: v.cpe,
          ics_advisories: v.ics_advisories || [] },
      });
    }
    for (const e of (res.edges || []).filter((x: any) => x.ot).slice(0, 5000)) {
      ops.push({ index: { _index: `${prefix}-ot-flows` } }, {
        '@timestamp': iso(e.last) || at, analysis_id: res.id, src: label(e.src), dst: label(e.dst), protocol: e.protocol,
        transport: e.transport, port: e.port, packets: e.packets, bytes: e.bytes, src_zone: e.src_zone || undefined,
        dst_zone: e.dst_zone || undefined, src_level: e.src_level || undefined, dst_level: e.dst_level || undefined,
        first: iso(e.first), last: iso(e.last),
      });
    }
    // running inventory: one document per device, first_seen kept from earlier analyses
    const inv = (res.assets || []).filter((a: any) => a.kind !== 'external');
    const ids = inv.map((a: any) => a.key.replace(/[^\w.:-]/g, '_'));
    let earlier: Record<string, any> = {};
    try {
      if (ids.length) {
        const got: any = await ctx.core.opensearch.client.asCurrentUser.mget({ index: `${prefix}-ot-inventory`,
          body: { ids } });
        for (const d of got.body.docs || []) if (d.found) earlier[d._id] = d._source;
      }
    } catch (e) {
      earlier = {};
    }
    inv.forEach((a: any, i: number) => {
      const old = earlier[ids[i]] || {};
      const doc = assetDoc(a);
      ops.push({ index: { _index: `${prefix}-ot-inventory`, _id: ids[i] } }, {
        '@timestamp': at, analysis_id: res.id, asset: { ...doc,
          first_seen: old.asset?.first_seen && doc.first_seen && old.asset.first_seen < doc.first_seen
            ? old.asset.first_seen : doc.first_seen || old.asset?.first_seen },
        analyses: Array.from(new Set([...(old.analyses || []), res.id])).slice(-50),
      });
    });
    if (!ops.length) return { indexed: 0 };
    try {
      let errors: any[] = [];
      let total = 0;
      for (let i = 0; i < ops.length; i += 4000) {
        const chunk = ops.slice(i, i + 4000);
        const r: any = await ctx.core.opensearch.client.asCurrentUser.bulk({ body: chunk, refresh: 'wait_for' });
        errors = errors.concat((r.body.items || []).filter((x: any) => x.index?.error));
        total += chunk.length / 2;
      }
      if (errors.length) {
        return { indexed: total - errors.length, index_error: errors[0].index.error.reason || errors[0].index.error.type };
      }
      for (const name of ['ot-findings', 'ot-assets', 'ot-inventory', 'ot-flows']) {
        try {
          await ctx.core.savedObjects.client.create('index-pattern',
            { title: `${prefix}-${name}*`, timeFieldName: '@timestamp' }, { id: `${prefix}-${name}`, overwrite: false });
        } catch (e) { /* exists */ }
      }
      return { indexed: total };
    } catch (e: any) {
      return { indexed: 0, index_error: e?.body?.error?.reason || e?.message || String(e) };
    }
  }

  // ---- routes --------------------------------------------------------------------------
  const simple = (method: 'get' | 'post', path: string, engine: (req: any) => string, adminOnly = false) =>
    (router as any)[method]({ path: `/api/netaudit/ot${path}`, validate: method === 'post'
      ? { body: schema.maybe(BODY), params: schema.maybe(schema.object({}, { unknowns: 'allow' })),
        query: schema.maybe(schema.object({}, { unknowns: 'allow' })) }
      : { params: schema.maybe(schema.object({}, { unknowns: 'allow' })), query: schema.maybe(schema.object({}, { unknowns: 'allow' })) } },
    async (ctx: RequestHandlerContext, req: any, response: any) => {
      try {
        const w = await who(ctx);
        if (adminOnly && !w.admin) return forbidden(response);
        const body = await call(engine(req), w, method === 'post' ? { json: req.body || {} } : {});
        return response.ok({ body: { ...body, you: { user: w.user, admin: w.admin } } });
      } catch (e) {
        return fail(response, e);
      }
    });

  simple('get', '/status', () => '/api/ot/status');
  simple('get', '/jobs', () => '/api/ot/jobs');
  simple('post', '/jobs', () => '/api/ot/jobs');
  simple('get', '/settings', () => '/api/ot/settings');
  simple('post', '/settings', () => '/api/ot/settings', true);
  simple('get', '/baseline', () => '/api/ot/baseline');
  simple('post', '/baseline', () => '/api/ot/baseline', true);
  simple('post', '/baseline/clear', () => '/api/ot/baseline/clear', true);
  simple('get', '/changes', () => '/api/ot/changes', true);

  for (const action of ['start', 'cancel', 'delete']) {
    router.post({ path: `/api/netaudit/ot/jobs/{id}/${action}`, validate: { params: ID, body: schema.maybe(BODY) } },
      async (ctx, req, response) => {
        try {
          return response.ok({ body: await call(`/api/ot/jobs/${req.params.id}/${action}`, await who(ctx), { json: {} }) });
        } catch (e) {
          return fail(response, e);
        }
      });
  }
  router.get({ path: '/api/netaudit/ot/jobs/{id}', validate: { params: ID } }, async (ctx, req, response) => {
    try {
      return response.ok({ body: await call(`/api/ot/jobs/${req.params.id}`, await who(ctx)) });
    } catch (e) {
      return fail(response, e);
    }
  });
  router.get({ path: '/api/netaudit/ot/jobs/{id}/result', validate: { params: ID } }, async (ctx, req, response) => {
    try {
      return response.ok({ body: await call(`/api/ot/jobs/${req.params.id}/result`, await who(ctx)) });
    } catch (e) {
      return fail(response, e);
    }
  });

  // capture upload: the browser sends the raw file; it is streamed to the engine, never buffered here
  router.post({
    path: '/api/netaudit/ot/jobs/{id}/files',
    validate: { params: ID, query: schema.object({ name: schema.string({ maxLength: 200 }) }), body: schema.stream() },
    options: { body: { output: 'stream', parse: false, accepts: ['application/octet-stream'],
      maxBytes: conf.ot.maxPcapMb * 1024 * 1024 }, timeout: { payload: 3_600_000, idleSocket: 3_660_000 } } as any,
  }, async (ctx, req, response) => {
    try {
      const length = Number(req.headers['content-length'] || 0);
      if (!length) return response.badRequest({ body: { message: 'Empty upload' } });
      const out = await call(`/api/ot/jobs/${req.params.id}/files?name=${encodeURIComponent(req.query.name)}`,
        await who(ctx), { stream: req.body as unknown as Readable, length });
      return response.ok({ body: out });
    } catch (e) {
      return fail(response, e);
    }
  });

  router.post({ path: '/api/netaudit/ot/jobs/{id}/report/{format}',
    validate: { params: schema.object({ id: schema.string(), format: schema.string() }), body: schema.maybe(BODY) } },
  async (ctx, req, response) => {
    const k = REPORTS[req.params.format];
    if (!k || !/^[0-9a-f]{12}$/.test(req.params.id)) return response.badRequest({ body: { message: 'Unknown report' } });
    try {
      const data = await call(`/api/ot/jobs/${req.params.id}/report?format=${req.params.format}`, await who(ctx),
        { json: req.body || {}, binary: true });
      return response.ok({ body: data, headers: { 'content-type': k.type,
        'content-disposition': `attachment; filename="ot-discovery-${req.params.id}.${k.ext}"` } });
    } catch (e) {
      return fail(response, e);
    }
  });

  // write a finished analysis to the indexer (the app calls this once when the analysis completes)
  router.post({ path: '/api/netaudit/ot/jobs/{id}/index', validate: { params: ID, body: schema.maybe(BODY) } },
    async (ctx, req, response) => {
      try {
        const w = await who(ctx);
        const job = await call(`/api/ot/jobs/${req.params.id}`, w);
        if (job.indexed) return response.ok({ body: job.indexed });
        const res = await call(`/api/ot/jobs/${req.params.id}/result`, w);
        const saved = await store(ctx, w, res);
        await call(`/api/ot/jobs/${req.params.id}/indexed`, w, { json: saved });
        return response.ok({ body: saved });
      } catch (e) {
        return fail(response, e);
      }
    });
}
