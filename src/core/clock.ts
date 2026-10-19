/** Every time-dependent module takes a clock so tests control time and nothing sleeps. */
export type Clock = () => Date

export const systemClock: Clock = () => new Date()
