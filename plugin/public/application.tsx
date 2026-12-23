import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import { NetauditApp } from './components/app';

export const renderApp = (core: CoreStart, { element }: AppMountParameters) => {
  core.chrome.setBreadcrumbs([{ text: 'Network device audit' }]);
  ReactDOM.render(<NetauditApp core={core} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
