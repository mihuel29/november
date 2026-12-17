import { expect, test } from 'vitest'
import { vectors } from './generate-vectors.mjs'
import fixture from '../spec-vectors.json'

test('native Node reference independently reproduces all published bytes', () => {
  expect(vectors).toEqual(fixture)
})
