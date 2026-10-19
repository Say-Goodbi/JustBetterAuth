import { createMemoryStorage } from '../../src/adapters/memory/storage'
import { runStorageConformance } from '../../src/testing/storage-conformance'

runStorageConformance('memory', async () => ({ storage: createMemoryStorage() }))
