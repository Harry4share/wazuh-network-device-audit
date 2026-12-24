import { readFileSync } from 'fs';
import { first } from 'rxjs/operators';
import { CoreSetup, CoreStart, Logger, Plugin, PluginInitializerContext } from '../../../src/core/server';
import { NetauditConfig } from '.';
import { defineRoutes } from './routes';
import { defineOtRoutes } from './routes/ot';

export class NetauditPlugin implements Plugin<{}, {}> {
  private readonly logger: Logger;
  private readonly ctx: PluginInitializerContext;

  constructor(initializerContext: PluginInitializerContext) {
    this.ctx = initializerContext;
    this.logger = initializerContext.logger.get();
  }

  public async setup(core: CoreSetup) {
    const conf = await this.ctx.config.create<NetauditConfig>().pipe(first()).toPromise();
    const tokenFor = () => {
      try {
        return readFileSync(conf.engineTokenFile, 'utf8').trim();
      } catch (e) {
        return '';
      }
    };
    if (!tokenFor()) {
      this.logger.warn(`netaudit: engine token file ${conf.engineTokenFile} is missing or unreadable; ` +
        'the Network device audit app will report the engine as not configured');
    }
    const router = core.http.createRouter();
    defineRoutes(router, conf, tokenFor, this.logger);
    defineOtRoutes(router, conf, tokenFor, this.logger);
    return {};
  }

  public start(core: CoreStart) {
    return {};
  }

  public stop() {}
}
