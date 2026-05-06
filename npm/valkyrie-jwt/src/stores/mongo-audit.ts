import type { ValkyrieAuditEvent, ValkyrieAuditSink, ValkyrieMongoStoreOptions } from '../types';

type MongoCollection = Record<string, (...args: any[]) => Promise<any> | any>;
type MongoDbLike = { collection(name: string): MongoCollection };

export class MongoValkyrieAuditSink implements ValkyrieAuditSink {
  private readonly collection: MongoCollection;

  constructor(db: MongoDbLike, options: ValkyrieMongoStoreOptions = {}) {
    this.collection = db.collection(options.auditEventsCollectionName ?? 'valkyrie_audit_events');
  }

  async write(auditEvent: ValkyrieAuditEvent): Promise<void> {
    await this.collection.insertOne({
      ...auditEvent,
      occurredAt: new Date(auditEvent.occurredAt)
    });
  }
}
