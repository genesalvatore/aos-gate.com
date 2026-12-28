// The small part of @openai/agents that this example uses, with the same names and shapes, so that
// it runs without installing the SDK. Run with --sdk to use the real package.

export class InputGuardrailTripwireTriggered extends Error {
  constructor(result) {
    super('Input guardrail triggered');
    this.result = result;
  }
}

export const tool = ({ name, description, parameters, execute }) => ({
  type: 'function',
  name,
  description,
  parameters,
  invoke: async (_context, input) => execute(JSON.parse(input)),
});

export class Agent {
  constructor(config) {
    Object.assign(this, { tools: [], inputGuardrails: [] }, config);
  }
}

export class OpenAIProvider {
  constructor({ baseURL, apiKey }) {
    this.request = async (body) => {
      const response = await fetch(`${baseURL}/chat/completions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
        body: JSON.stringify(body),
      });
      if (!response.ok) throw Object.assign(new Error(await response.text()), { status: response.status });
      return (await response.json()).choices[0].message;
    };
  }
}

export class Runner {
  constructor({ modelProvider }) {
    this.provider = modelProvider;
  }

  async run(agent, input) {
    for (const guardrail of agent.inputGuardrails) {
      const output = await guardrail.execute({ agent, input, context: {} });
      if (output.tripwireTriggered) throw new InputGuardrailTripwireTriggered({ guardrail, output });
    }
    const messages = [{ role: 'system', content: agent.instructions }, { role: 'user', content: input }];
    const tools = agent.tools.map(({ name, description, parameters }) => (
      { type: 'function', function: { name, description, parameters } }));
    for (let turn = 0; turn < 5; turn++) {
      const reply = await this.provider.request({ model: agent.model, messages, tools });
      if (!reply.tool_calls) return { finalOutput: reply.content };
      messages.push(reply);
      for (const { id, function: call } of reply.tool_calls) {
        const output = await agent.tools.find(({ name }) => name === call.name).invoke({}, call.arguments);
        messages.push({ role: 'tool', tool_call_id: id, content: String(output) });
      }
    }
    throw new Error('Too many turns');
  }
}
