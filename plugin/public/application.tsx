import React from 'react';
import ReactDOM from 'react-dom';
import { AppMountParameters, CoreStart } from '../../../src/core/public';
import { NetauditApp } from './components/app';
import { OtApp } from './components/ot';

export const renderApp = (core: CoreStart, { element }: AppMountParameters) => {
  core.chrome.setBreadcrumbs([{ text: 'Network device audit' }]);
  ReactDOM.render(<NetauditApp core={core} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};

export const renderOtApp = (core: CoreStart, { element }: AppMountParameters) => {
  core.chrome.setBreadcrumbs([{ text: 'OT asset discovery' }]);
  ReactDOM.render(<OtApp core={core} />, element);
  return () => ReactDOM.unmountComponentAtNode(element);
};
