import React from 'react';
import ForgeReconciler from '@forge/react';
import { SecurityIssuePanel } from './ui/issue_panel';
import { runMCP } from './mcp/handler';

/**
 * Modern Forge React UI Kit issue panel entrypoint
 */
export const run = ForgeReconciler.render(
  <React.StrictMode>
    <SecurityIssuePanel />
  </React.StrictMode>
);

export { runMCP };
