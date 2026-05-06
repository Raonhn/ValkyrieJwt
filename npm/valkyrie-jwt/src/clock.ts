import type { ValkyrieClock } from './types';

export class SystemValkyrieClock implements ValkyrieClock {
  utcNow(): Date {
    return new Date();
  }
}
