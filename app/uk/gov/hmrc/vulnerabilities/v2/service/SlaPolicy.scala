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

import java.time.{Duration, Instant}
import java.time.temporal.ChronoUnit.DAYS
import uk.gov.hmrc.vulnerabilities.v2.model.deployment.{DeploymentSla, Priority}
import uk.gov.hmrc.vulnerabilities.v2.model.deployment.Priority.*

object SlaPolicy:
  def priority(cvss: Option[Double], epss: Option[Double], kev: Option[Boolean], internetFacing: Option[Boolean]): Priority =
    val exploitSignal = kev.contains(true) || epss.exists(_ > 0.1)
    (cvss, internetFacing) match
      case (Some(score), _) if score >= 9     => Immediate
      case (_, Some(true) ) if exploitSignal  => Immediate
      case (Some(score), _) if score >= 7     => Expedite
      case (_, Some(false)) if exploitSignal  => Expedite
      case (Some(score), _) if score >= 4     => Schedule
      case _                                  => Monitor

  def remaining(sla: DeploymentSla, now: Instant): Option[Duration] =
    sla.deadline.map(deadline => Duration.between(sla.pausedAt.getOrElse(now), deadline))

  def initial(priority: Priority, detectedAt: Instant, now: Instant): DeploymentSla =
    val deadline = priority.slaDays.map(days => detectedAt.plus(days.toLong, DAYS))
    assess(DeploymentSla(deadline, false, false, deadline.map(_ => "running"), deadline.map(_ => detectedAt)), now)

  def recalculate(sla: DeploymentSla, oldPriority: Priority, newPriority: Priority, detectedAt: Instant, now: Instant): DeploymentSla =
    val current = assess(sla, now)
    if current.breached || oldPriority == newPriority then current
    else
      val effectiveNow = current.pausedAt.getOrElse(now)
      val escalating = newPriority.ordinal < oldPriority.ordinal
      val revised = newPriority.slaDays.map: days =>
        val window = Duration.ofDays(days.toLong)
        val candidate =
          if escalating then window
          else window.minus(Duration.between(detectedAt, effectiveNow)).plusMillis(current.pausedMillis)

        (escalating, remaining(current, now)) match
          case (true, Some(existing) ) if existing.compareTo(candidate) <= 0 => existing
          case (false, Some(existing)) if existing.compareTo(candidate) >= 0 => existing
          case _                                                             => candidate
      assess(current.copy(
        deadline       = revised.map(effectiveNow.plus),
        clockStartedAt = revised.map(_ => current.clockStartedAt.getOrElse(now)),
        status         = if current.pausedAt.nonEmpty then Some("paused") else revised.map(_ => "running")
      ), now)

  def pause(sla: DeploymentSla, now: Instant): DeploymentSla =
    val current = assess(sla, now)
    if current.pausedAt.nonEmpty then current
    else current.copy(status = Some("paused"), pausedAt = Some(now))

  def resume(sla: DeploymentSla, now: Instant): DeploymentSla =
    sla.pausedAt.fold(sla): pausedAt =>
      val duration = Duration.between(pausedAt, now)
      assess(sla.copy(
        deadline     = if sla.breached then sla.deadline else sla.deadline.map(_.plus(duration)),
        status       = sla.deadline.map(_ => "running"),
        pausedAt     = None,
        pausedMillis = sla.pausedMillis + duration.toMillis
      ), now)

  def assess(sla: DeploymentSla, now: Instant): DeploymentSla =
    val effectiveNow = sla.pausedAt.getOrElse(now)
    val breachedAt = sla.breachedAt.orElse(sla.deadline.filter(deadline => !deadline.isAfter(effectiveNow)))
    val breached = sla.breached || breachedAt.nonEmpty
    sla.copy(
      breached   = breached,
      breachedAt = breachedAt,
      nearBreach = !breached && sla.deadline.exists(deadline => !deadline.isAfter(effectiveNow.plus(5, DAYS)))
    )
