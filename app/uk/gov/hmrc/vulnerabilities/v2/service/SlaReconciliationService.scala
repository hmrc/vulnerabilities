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

package uk.gov.hmrc.vulnerabilities.v2.service

import java.time.Instant
import java.time.temporal.ChronoUnit.{DAYS, MILLIS}
import javax.inject.{Inject, Singleton}
import play.api.libs.json.{JsObject, Json}
import scala.concurrent.{ExecutionContext, Future}
import uk.gov.hmrc.vulnerabilities.v2.model.deployment.{DeploymentSla, OccurrenceState}
import uk.gov.hmrc.vulnerabilities.v2.persistence.{HistoryActor, OccurrenceHistoryRepository, ServiceOccurrenceRecord, ServiceOccurrenceRepository, MongoTransactionHandler, VulnerabilityOccurrenceRepository, VulnerabilityRecord, VulnerabilityRepository}
import uk.gov.hmrc.vulnerabilities.v2.persistence.OccurrenceHistoryRepository.OccurrenceChange
import uk.gov.hmrc.vulnerabilities.v2.persistence.MongoTransactionHandler.Transaction

@Singleton
class SlaReconciliationService @Inject()(
  transactions   : MongoTransactionHandler,
  vulnerabilities: VulnerabilityRepository,
  occurrences    : ServiceOccurrenceRepository,
  evidence       : VulnerabilityOccurrenceRepository,
  history        : OccurrenceHistoryRepository
)(using ExecutionContext):
  def reconcileScan(service: String, version: String, publicServices: Option[Set[String]]): Future[Unit] =
    evidence.findVulnerabilityIdsForVersion(service, version).flatMap: ids =>
      if ids.isEmpty then Future.unit
      else reconcile(Some(ids), publicServices, "xray")

  def reconcileRoutes(publicServices: Option[Set[String]]): Future[Unit] =
    reconcile(None, publicServices, "internet-exposure")

  def refreshExploitSignals(epss: Option[Map[String, Double]], kev: Option[Set[String]]): Future[Unit] =
    if epss.isEmpty && kev.isEmpty then Future.unit
    else
      vulnerabilities.findKnownCveIds().flatMap: ids =>
        val now = Instant.now().truncatedTo(MILLIS)
        serial(ids): id =>
          transactions.run: transaction =>
            vulnerabilities.findById(transaction, id).flatMap:
              case None => Future.unit
              case Some(current) =>
                val updated = current.copy(
                  epss = epss.fold(current.epss)(_.get(id)),
                  kev  = kev.fold(current.kev)(catalogue => Some(catalogue.contains(id)))
                )
                val persistEnrichment =
                  if updated == current then Future.unit
                  else vulnerabilities.updateExploitSignals(transaction, id, updated.epss, updated.kev)
                persistEnrichment.flatMap: _ =>
                  reconcileSignalUpdate(transaction, current, updated, now, "exploit-feeds")

  def reconcileSignalUpdate(
    transaction: Transaction,
    previous: VulnerabilityRecord,
    updated: VulnerabilityRecord,
    now: Instant,
    source: String
  ): Future[Unit] =
    occurrences.findByVulnerabilityId(transaction, updated.vuln_id).flatMap: rows =>
      serial(rows): before =>
        val exposure = before.internet_facing
        save(transaction, before, calculateChange(before, updated, exposure, now, source, Some(previous)))

  def recordDecision(
    service        : String,
    vulnerabilityId: String,
    state          : OccurrenceState,
    justification  : String,
    actor          : HistoryActor,
    reason         : String,
    sources        : Seq[JsObject]
  ): Future[Boolean] =
    require(justification.trim.nonEmpty, "An occurrence decision requires justification")
    val now = Instant.now().truncatedTo(MILLIS)
    transactions.run: transaction =>
      occurrences.findByServiceAndVulnerabilityId(transaction, service, vulnerabilityId).flatMap:
        case None         => Future.successful(false)
        case Some(before) =>
          val sla = applyState(before.sla, state, now)
          val after = before.copy(state = state, sla = sla, state_changed_at = Some(now), justification = Some(justification))
          val event = if before.state == state then "decision_updated" else "state_changed"
          save(transaction, before, OccurrenceChange(after, event, now, actor, reason, sources)).map(_ => true)

  private def reconcile(ids: Option[Seq[String]], publicServices: Option[Set[String]], source: String): Future[Unit] =
    val now = Instant.now().truncatedTo(MILLIS)
    occurrences.findOccurrenceIds(ids).flatMap: occurrenceIds =>
      serial(occurrenceIds): id =>
        transactions.run: transaction =>
          occurrences.findByOccurrenceId(transaction, id).flatMap:
            case None         => Future.unit
            case Some(before) =>
              vulnerabilities.findById(transaction, before.vuln_id).flatMap:
                case None                => Future.unit
                case Some(vulnerability) =>
                  val exposure = publicServices.map(_.contains(before.service)).orElse(before.internet_facing)
                  save(transaction, before, calculateChange(before, vulnerability, exposure, now, source))

  private def serial[A](ids: Seq[A])(update: A => Future[Unit]): Future[Unit] =
    ids.foldLeft(Future.unit)((previous, id) => previous.flatMap(_ => update(id)))

  private def calculateChange(
    before       : ServiceOccurrenceRecord,
    vulnerability: VulnerabilityRecord,
    exposure     : Option[Boolean],
    now          : Instant,
    source       : String,
    previousSignals: Option[VulnerabilityRecord] = None
  ): OccurrenceChange =
    val priority = SlaPolicy.priority(vulnerability.cvss_score, vulnerability.epss, vulnerability.kev, exposure)
    val reopen = before.state == OccurrenceState.riskAccepted && previousSignals.exists: previous =>
      val previousPriority = SlaPolicy.priority(previous.cvss_score, previous.epss, previous.kev, exposure)
      priority.ordinal < previousPriority.ordinal
    val expired = previousSignals.isEmpty && before.state == OccurrenceState.noFixAvailable &&
      before.state_changed_at.exists(changedAt => !changedAt.plus(7, DAYS).isAfter(now))
    val state = if expired || reopen then OccurrenceState.actionable else before.state
    val slaBefore = before.sla
    val previouslyUnclassified = before.synthetic_initialisation.contains(true)
    val recalculated =
      if previouslyUnclassified && !slaBefore.breached then
        SlaPolicy.initial(priority, before.first_detected, slaBefore.pausedAt.getOrElse(now))
          .copy(pausedAt = slaBefore.pausedAt, pausedMillis = slaBefore.pausedMillis)
      else SlaPolicy.recalculate(slaBefore, before.priority, priority, before.first_detected, now)
    val sla = applyState(recalculated, state, now)
    val after = before.copy(
      priority                 = priority,
      state                    = state,
      sla                      = sla,
      state_changed_at         = if expired || reopen then Some(now) else before.state_changed_at,
      justification            = if expired || reopen then None else before.justification,
      internet_facing          = exposure,
      synthetic_initialisation = if previouslyUnclassified then Some(false) else before.synthetic_initialisation
    )
    val eventType =
      if reopen then "occurrence_reopened"
      else if expired then "state_changed"
      else if !slaBefore.breached && sla.breached then "sla_breached"
      else if before.priority != after.priority then "priority_recalculated"
      else if slaBefore.pausedAt.isEmpty && sla.pausedAt.nonEmpty then "sla_paused"
      else if slaBefore.pausedAt.nonEmpty && sla.pausedAt.isEmpty then "sla_resumed"
      else "sla_updated"
    val reason =
      if reopen then "Priority increased after vulnerability signals changed"
      else if expired then "No fix available decision expired"
      else "SLA recalculated"
    OccurrenceChange(after, eventType, now, HistoryActor("system", source), reason, Seq(Json.obj("type" -> source)))

  private def applyState(sla: DeploymentSla, state: OccurrenceState, now: Instant) =
    state match
      case OccurrenceState.resolved   => sla
      case OccurrenceState.actionable => SlaPolicy.resume(sla, now)
      case _                          => SlaPolicy.pause(sla, now)

  private def save(transaction: Transaction, before: ServiceOccurrenceRecord, change: OccurrenceChange): Future[Unit] =
    if before == change.after then Future.unit
    else
      for
        _ <- occurrences.update(transaction, before, change.after)
        _ <- history.appendChange(transaction, before, change)
        _ <- if change.eventType != "sla_breached" && !before.sla.breached && change.after.sla.breached
             then history.appendChange(transaction, before, change.copy(eventType = "sla_breached", reason = "SLA deadline reached"))
             else Future.unit
      yield ()
