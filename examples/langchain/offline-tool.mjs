// The small part of `tool()` from @langchain/core/tools that this example uses, so that it runs
// without installing LangChain. Run with --sdk to use the real package.

import { randomUUID } from 'node:crypto';

export function tool(func, { name, description, schema }) {
  return {
    name,
    description,
    schema,
    async invoke(input, config = {}) {
      const args = input?.type === 'tool_call' ? input.args : input;
      for (const handler of config.callbacks ?? []) {
        await handler.handleToolStart?.({ name }, JSON.stringify(args), randomUUID(), undefined, [], {}, name);
      }
      return this._call(args);
    },
    _call: async (args) => func(args),
  };
}
