import { schema } from '@osd/config-schema';
import { IRouter, Logger, RequestHandlerContext } from '../../../../src/core/server';
import { NetauditConfig } from '..';

const BODY = schema.object({}, { unknowns: 'allow' });
const KINDS: Record<string, { path: string; type: string; ext: string }> = {
  pdf: { path: '/api/report.pdf', type: 'application/pdf', ext: 'pdf' },
  html: { path: '/api/report', type: 'text/html; charset=utf-8', ext: 'html' },
  xlsx: { path: '/api/report.xlsx', type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ext: 'xlsx' },
  change: { path: '/api/compare.pdf', type: 'application/pdf', ext: 'pdf' },
};

class EngineError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export function defineRoutes(router: IRouter, conf: NetauditConfig, tokenFor: () => string, logger: Logger) {
  const maxBytes = conf.maxUploadMb * 1024 * 1024;
  const opts = { body: { maxBytes, accepts: ['application/json'] } } as any;

  async function whoAmI(ctx: RequestHandlerContext): Promise<string> {
    try {
      const res: any = await ctx.core.opensearch.client.asCurrentUser.transport.request({
        method: 'GET', path: '/_plugins/_security/api/account',
      });
      return String(res.body?.user_name || 'wazuh-dashboard');
    } catch (e) {
      return 'wazuh-dashboard';
    }
  }

  async function engine(path: string, user: string, body?: unknown, binary = false): Promise<any> {
    const token = tokenFor();
    if (!token) {
      throw new EngineError(503, `The netaudit engine is not configured: create ${conf.engineTokenFile} ` +
        '(run scripts/install-engine.sh, see docs/INSTALL.md).');
    }
    let res: Response;
    try {
      res = await fetch(conf.engineUrl.replace(/\/$/, '') + path, {
        method: body === undefined ? 'GET' : 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}`, 'X-Netaudit-User': user },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (e: any) {
      throw new EngineError(502, `Cannot reach the netaudit engine at ${conf.engineUrl}: ${e?.cause?.code || e.message}`);
    }
    if (!res.ok) {
      let msg = res.statusText;
      try {
        msg = (await res.json()).error || msg;
      } catch (e) { /* not JSON */ }
      throw new EngineError(res.status === 401 ? 502 : res.status,
        res.status === 401 ? 'The netaudit engine rejected the API token' : msg);
    }
    return binary ? Buffer.from(await res.arrayBuffer()) : res.json();
  }

  const fail = (response: any, e: any) => {
    if (e instanceof EngineError) {
      return response.customError({ statusCode: e.status, body: { message: e.message } });
    }
    logger.error(`netaudit: ${e?.stack || e}`);
    return response.customError({ statusCode: 500, body: { message: String(e?.message || e) } });
  };

  // ---- results to the Wazuh indexer, as the signed-in user ----------------------------
  async function store(ctx: RequestHandlerContext, user: string, results: any[]) {
    if (!conf.storeResults) {
      return { indexed: 0 };
    }
    const now = new Date().toISOString();
    const ops: any[] = [];
    for (const r of results) {
      if (!r || r.error) continue;
      const auditId = `${r.hostname}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const device = { hostname: r.hostname, platform: r.vendor, model: r.model, version: r.version, role: r.role,
        source_file: r.source };
      const gaps = (r.coverage || []).filter((c: any) => c.status === 'limited' || c.status === 'not_covered')
        .map((c: any) => c.label);
      ops.push({ index: { _index: `${conf.indexPrefix}-audits` } }, {
        '@timestamp': now, audit_id: auditId, user, device, score: r.score, grade: r.grade, counts: r.counts,
        accepted: r.accepted || 0, vulnerabilities: (r.vulns || []).length,
        exploited: (r.vulns || []).filter((v: any) => v.kev).length, coverage_gaps: gaps,
        checks: (r.checks || []).length, checks_with_issues: (r.checks || []).filter((c: any) => c.result === 'issue').length,
      });
      for (const f of r.findings || []) {
        ops.push({ index: { _index: `${conf.indexPrefix}-findings` } }, {
          '@timestamp': now, audit_id: auditId, user, device,
          finding: { check_id: f.check_id, title: f.title, severity: f.severity, category: f.category,
            evidence: String(f.evidence || '').slice(0, 4000), recommendation: f.recommendation, line: f.line,
            accepted: !!(f.accepted && !f.accepted.expired), controls: f.controls || {},
            affected_items: f.table ? f.table.rows.length : 0 },
        });
      }
      for (const v of r.vulns || []) {
        ops.push({ index: { _index: `${conf.indexPrefix}-findings` } }, {
          '@timestamp': now, audit_id: auditId, user, device,
          vulnerability: { id: v.id, score: v.score, priority: v.priority, kev: !!v.kev, epss: v.epss,
            fixed_in: v.fixed_in, match: v.match, source: v.source || 'NVD' },
        });
      }
    }
    if (!ops.length) return { indexed: 0 };
    try {
      const res: any = await ctx.core.opensearch.client.asCurrentUser.bulk({ body: ops, refresh: 'wait_for' });
      const errors = (res.body.items || []).filter((i: any) => i.index?.error);
      if (errors.length) {
        return { indexed: ops.length / 2 - errors.length, index_error: errors[0].index.error.reason || errors[0].index.error.type };
      }
      try {   // index patterns for Discover and dashboards; ignore "already exists"
        for (const name of ['findings', 'audits']) {
          await ctx.core.savedObjects.client.create('index-pattern',
            { title: `${conf.indexPrefix}-${name}*`, timeFieldName: '@timestamp' },
            { id: `${conf.indexPrefix}-${name}`, overwrite: false });
        }
      } catch (e) { /* exists */ }
      return { indexed: ops.length / 2 };
    } catch (e: any) {
      return { indexed: 0, index_error: e?.body?.error?.reason || e?.message || String(e) };
    }
  }

  // ---- routes --------------------------------------------------------------------------
  router.get({ path: '/api/netaudit/status', validate: false }, async (ctx, req, response) => {
    try {
      const st = await engine('/api/status', await whoAmI(ctx));
      return response.ok({ body: { ...st, store: conf.storeResults, indexPrefix: conf.indexPrefix } });
    } catch (e) {
      return fail(response, e);
    }
  });

  for (const name of ['inspect', 'extract', 'compare']) {
    router.post({ path: `/api/netaudit/${name}`, validate: { body: BODY }, options: opts }, async (ctx, req, response) => {
      try {
        return response.ok({ body: await engine(`/api/${name}`, await whoAmI(ctx), req.body) });
      } catch (e) {
        return fail(response, e);
      }
    });
  }

  router.post({ path: '/api/netaudit/analyze', validate: { body: BODY }, options: opts }, async (ctx, req, response) => {
    try {
      const user = await whoAmI(ctx);
      const res = await engine('/api/analyze', user, req.body);
      const saved = (req.body as any).store === false ? { indexed: 0 } : await store(ctx, user, res.results || []);
      return response.ok({ body: { ...res, ...saved } });
    } catch (e) {
      return fail(response, e);
    }
  });

  router.post({ path: '/api/netaudit/report/{kind}', validate: { body: BODY, params: schema.object({ kind: schema.string() }) },
    options: opts }, async (ctx, req, response) => {
    const k = KINDS[req.params.kind];
    if (!k) return response.badRequest({ body: { message: 'Unknown report type' } });
    try {
      const data = await engine(k.path, await whoAmI(ctx), req.body, true);
      return response.ok({ body: data, headers: { 'content-type': k.type,
        'content-disposition': `attachment; filename="netaudit-${req.params.kind}.${k.ext}"` } });
    } catch (e) {
      return fail(response, e);
    }
  });

  router.get({ path: '/api/netaudit/risks', validate: false }, async (ctx, req, response) => {
    try {
      return response.ok({ body: await engine('/api/risks', await whoAmI(ctx)) });
    } catch (e) {
      return fail(response, e);
    }
  });
  for (const name of ['accept', 'revoke']) {
    router.post({ path: `/api/netaudit/risks/${name}`, validate: { body: BODY } }, async (ctx, req, response) => {
      try {
        return response.ok({ body: await engine(`/api/risks/${name}`, await whoAmI(ctx), req.body) });
      } catch (e) {
        return fail(response, e);
      }
    });
  }

  router.get({ path: '/api/netaudit/history', validate: false }, async (ctx, req, response) => {
    try {
      const res: any = await ctx.core.opensearch.client.asCurrentUser.search({
        index: `${conf.indexPrefix}-audits`, size: 200, ignore_unavailable: true,
        body: { sort: [{ '@timestamp': { order: 'desc' } }], query: { match_all: {} } },
      });
      return response.ok({ body: { audits: (res.body.hits?.hits || []).map((h: any) => h._source) } });
    } catch (e: any) {
      return response.ok({ body: { audits: [], error: e?.body?.error?.reason || e?.message } });
    }
  });
}
