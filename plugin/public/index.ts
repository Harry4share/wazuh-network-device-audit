import './index.scss';
import { NetauditPublicPlugin } from './plugin';

export function plugin() {
  return new NetauditPublicPlugin();
}
