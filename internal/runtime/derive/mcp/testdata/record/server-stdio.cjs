// SPDX-License-Identifier: AGPL-3.0-only
const c = require('./common.cjs');
const { StdioServerTransport } = c.r('@modelcontextprotocol/sdk/server/stdio.js');
c.makeServer().connect(new StdioServerTransport());
