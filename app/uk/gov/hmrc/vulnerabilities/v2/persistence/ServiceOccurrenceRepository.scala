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

import javax.inject.{Inject, Singleton}
import uk.gov.hmrc.vulnerabilities.v2.persistence.MongoTransactionHandler.Transaction
import org.mongodb.scala.bson.BsonDocument
import play.api.libs.json.{JsObject, Json}
import org.mongodb.scala.model.{Filters, IndexModel, IndexOptions, Indexes}
import uk.gov.hmrc.mongo.MongoComponent
import uk.gov.hmrc.mongo.play.json.PlayMongoRepository
import scala.concurrent.{ExecutionContext, Future}

@Singleton
class ServiceOccurrenceRepository @Inject()(mongo: MongoComponent)(using ExecutionContext)
  extends PlayMongoRepository[ServiceOccurrenceRecord](
    collectionName = "service_occurrences_v2",
    mongoComponent = mongo,
    domainFormat = ServiceOccurrenceRecord.mongoFormat,
    indexes = Seq(
      IndexModel(Indexes.ascending("vuln_id", "service"), IndexOptions().unique(true)),
      IndexModel(Indexes.ascending("occurrence_id"), IndexOptions().unique(true))
    ),
    replaceIndexes = false
  ):
  override lazy val requiresTtlIndex = false

  def findByIds(service: String, ids: Seq[String], maximum: Int): Future[Seq[ServiceOccurrenceRecord]] =
    val filter = Filters.and(Filters.equal("service", service), Filters.in("vuln_id", ids*))
    collection.find(filter)
      .limit(maximum + 1).toFuture()

  def findByVulnerabilityId(id: String): Future[Seq[ServiceOccurrenceRecord]] =
    collection.find(Filters.equal("vuln_id", id)).toFuture()

  def findOccurrenceIds(vulnerabilityIds: Option[Seq[String]]): Future[Seq[String]] =
    val filter = vulnerabilityIds.fold(Filters.empty())(ids => Filters.in("vuln_id", ids*))
    collection.find(filter).map(_.occurrence_id).toFuture()

  def findStoredInternetExposure(service: String): Future[Option[Boolean]] =
    val filter = Filters.and(Filters.equal("service", service), Filters.in("internet_facing", true, false))
    collection.distinct[java.lang.Boolean]("internet_facing", filter).toFuture().map:
      case Seq(exposure) => Some(exposure.booleanValue())
      case _             => None

  def findByOccurrenceId(transaction: Transaction, id: String): Future[Option[ServiceOccurrenceRecord]] =
    collection.find(transaction.session, Filters.equal("occurrence_id", id)).headOption()

  def findByServiceAndVulnerabilityId(transaction: Transaction, service: String, vulnerabilityId: String): Future[Option[ServiceOccurrenceRecord]] =
    val filter = Filters.and(Filters.equal("service", service), Filters.equal("vuln_id", vulnerabilityId))
    collection.find(transaction.session, filter).headOption()

  def findByVulnerabilityId(transaction: Transaction, id: String): Future[Seq[ServiceOccurrenceRecord]] =
    collection.find(transaction.session, Filters.equal("vuln_id", id)).toFuture()

  def insert(transaction: Transaction, record: ServiceOccurrenceRecord): Future[Unit] =
    collection.insertOne(transaction.session, record).toFuture().map(_ => ())

  def update(transaction: Transaction, before: ServiceOccurrenceRecord, after: ServiceOccurrenceRecord): Future[Unit] =
    val original = ServiceOccurrenceRecord.mongoFormat.writes(before)
    val updated = ServiceOccurrenceRecord.mongoFormat.writes(after)
    val changed = JsObject(updated.fields.filter((key, value) => !original.value.get(key).contains(value)))
    val cleared = JsObject((original.keys -- updated.keys).toSeq.map(_ -> Json.toJson("")))
    val update = BsonDocument(Json.stringify(Json.obj("$set" -> changed, "$unset" -> cleared)))
    collection.updateOne(transaction.session, Filters.equal("occurrence_id", before.occurrence_id), update).toFuture().map(_ => ())
