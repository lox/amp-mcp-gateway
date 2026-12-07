import { expect, test } from 'bun:test'
import register from '../../docs/reviews/pinned-models.js'

test('production review plugin only registers its pinned review modes', () => {
  const modes: any[] = []
  // Production setup must need no event hooks, workspace or shell access.
  register({
    createAgent: (definition: any) => ({ definition }),
    registerAgentMode: (mode: any) => modes.push(mode),
  })
  expect(modes.map(mode => mode.key)).toEqual(['reviewbot-v1', 'reviewbot-v1-escalate'])
  for (const mode of modes) {
    expect(mode.agent.extends).toBe('medium')
    expect(typeof mode.agent.model).toBe('string')
    expect(mode.agent.model.length).toBeGreaterThan(0)
    expect(mode.agent.oracle?.model).toBe(mode.agent.model)
    expect(mode.agent.display).toEqual({ label: mode.key })
  }
  expect(modes[0].agent.model).not.toBe(modes[1].agent.model)
})
