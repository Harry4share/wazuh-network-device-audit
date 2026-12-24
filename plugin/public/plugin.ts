import { AppMountParameters, CoreSetup, CoreStart, Plugin } from '../../../src/core/public';
import { APP_ID, OT_APP_ID, OT_NAME, PLUGIN_NAME } from '../common';

// Same category object the Wazuh plugin registers ("Endpoint security"), so the app sits next to
// Configuration assessment, Malware detection and File integrity monitoring in the Wazuh menu.
const CATEGORY = {
  id: 'wz-category-endpoint-security',
  label: 'Endpoint security',
  order: 200,
  euiIconType: 'monitoringApp' as const,
};

export class NetauditPublicPlugin implements Plugin<{}, {}> {
  public setup(core: CoreSetup) {
    core.application.register({
      id: APP_ID,
      title: PLUGIN_NAME,
      order: 203,
      category: CATEGORY,
      async mount(params: AppMountParameters) {
        const { renderApp } = await import('./application');
        const [coreStart] = await core.getStartServices();
        return renderApp(coreStart, params);
      },
    });
    core.application.register({
      id: OT_APP_ID,
      title: OT_NAME,
      order: 204,
      category: CATEGORY,
      async mount(params: AppMountParameters) {
        const { renderOtApp } = await import('./application');
        const [coreStart] = await core.getStartServices();
        return renderOtApp(coreStart, params);
      },
    });
    return {};
  }

  public start(core: CoreStart) {
    return {};
  }

  public stop() {}
}
