import type { ValkyrieAuditEvent, ValkyrieAuditSink } from './types';

export class NullValkyrieAuditSink implements ValkyrieAuditSink {
  async write(): Promise<void> {}
}

export class InMemoryValkyrieAuditSink implements ValkyrieAuditSink {
  readonly events: ValkyrieAuditEvent[] = [];

  async write(auditEvent: ValkyrieAuditEvent): Promise<void> {
    this.events.push({ ...auditEvent });
  }
}
