import { schema, TypeOf } from '@osd/config-schema';
import { PluginConfigDescriptor, PluginInitializerContext } from '../../../src/core/server';
import { NetauditPlugin } from './plugin';

export const configSchema = schema.object({
  enabled: schema.boolean({ defaultValue: true }),
  // the bundled netaudit engine (engine_api.py), listening on 127.0.0.1 of the dashboard host
  engineUrl: schema.string({ defaultValue: 'http://127.0.0.1:9100' }),
  engineTokenFile: schema.string({ defaultValue: '/etc/wazuh-dashboard/netaudit.token' }),
  // results are written to <indexPrefix>-audits and <indexPrefix>-findings as the signed-in user
  indexPrefix: schema.string({ defaultValue: 'netaudit' }),
  storeResults: schema.boolean({ defaultValue: true }),
  maxUploadMb: schema.number({ defaultValue: 50, min: 1, max: 200 }),
  // OT asset discovery (passive PCAP analysis)
  ot: schema.object({
    // Wazuh/OpenSearch security roles (or backend roles) whose users get the Administration tab
    adminRoles: schema.arrayOf(schema.string(), { defaultValue: ['all_access', 'netaudit_admin'] }),
    // largest capture the dashboard will stream to the engine (the engine has its own limit too)
    maxPcapMb: schema.number({ defaultValue: 2048, min: 1, max: 20480 }),
  }),
});
export type NetauditConfig = TypeOf<typeof configSchema>;

export const config: PluginConfigDescriptor<NetauditConfig> = { schema: configSchema };

export function plugin(initializerContext: PluginInitializerContext) {
  return new NetauditPlugin(initializerContext);
}
