/*
 * Copyright 2026 HM Revenue & Customs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package uk.gov.hmrc.vulnerabilities.v2.persistence

import java.time.Instant
import java.util.UUID
import play.api.libs.json.{JsNull, JsObject, Json}
import javax.inject.{Inject, Singleton}
import uk.gov.hmrc.vulnerabilities.v2.persistence.MongoTransactionHandler.Transaction
import org.mongodb.scala.model.{IndexModel, IndexOptions, Indexes}
import uk.gov.hmrc.mongo.MongoComponent
import uk.gov.hmrc.mongo.play.json.PlayMongoRepository
import scala.concurrent.{ExecutionContext, Future}

@Singleton
class OccurrenceHistoryRepository @Inject()(mongo: MongoComponent)(using ExecutionContext)
  extends PlayMongoRepository[HistoryRecord](
    collectionName = "occurrence_history_v2",
    mongoComponent = mongo,
    domainFormat = HistoryRecord.mongoFormat,
    indexes = Seq(
      IndexModel(Indexes.ascending("event_id"), IndexOptions().unique(true)),
      IndexModel(Indexes.ascending("vuln_id", "service", "occurred_at"))
    ),
    replaceIndexes = false
  ):
  override lazy val requiresTtlIndex = false

  def insert(transaction: Transaction, record: HistoryRecord): Future[Unit] =
    collection.insertOne(transaction.session, record).toFuture().map(_ => ())

  def appendChange(
    transaction: Transaction,
    before: ServiceOccurrenceRecord,
    change: OccurrenceHistoryRepository.OccurrenceChange
  ): Future[Unit] =
    val OccurrenceHistoryRepository.OccurrenceChange(after, eventType, at, actor, reason, sources) = change
    def fields(record: ServiceOccurrenceRecord): JsObject =
      ServiceOccurrenceRecord.mongoFormat.writes(record) ++ Json.obj("sla_paused_at" -> record.sla.pausedAt)
    val oldFields = fields(before)
    val newFields = fields(after)
    val changes = JsObject((oldFields.keys ++ newFields.keys).toSeq.sorted.flatMap: key =>
      val from = oldFields.value.getOrElse(key, JsNull)
      val to = newFields.value.getOrElse(key, JsNull)
      Option.when(from != to)(key -> Json.obj("from" -> from, "to" -> to))
    )
    val event = HistoryRecord(UUID.randomUUID().toString, before.vuln_id, Some(before.service), eventType,
      at, actor, changes, reason, sources)
    insert(transaction, event)

object OccurrenceHistoryRepository:
  final case class OccurrenceChange(
    after    : ServiceOccurrenceRecord,
    eventType: String,
    at       : Instant,
    actor    : HistoryActor,
    reason   : String,
    sources  : Seq[JsObject]
  )
