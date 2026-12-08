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
import java.time.temporal.ChronoUnit.DAYS
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import uk.gov.hmrc.vulnerabilities.v2.model.deployment.Priority.*

class SlaPolicySpec extends AnyWordSpec with Matchers:
  private val detected = Instant.parse("2026-09-01T00:00:00Z")

  "SLA priorities" should:
    "apply the baseline and elevate it only for a qualifying exploit signal and known exposure" in:
      SlaPolicy.priority(Some(9.5), None, None, None) shouldBe Immediate
      SlaPolicy.priority(Some(8.5), Some(0.02), Some(false), Some(true)) shouldBe Expedite
      SlaPolicy.priority(Some(6.0), Some(0.1), Some(false), Some(false)) shouldBe Schedule
      SlaPolicy.priority(Some(6.0), None, Some(true), Some(true)) shouldBe Immediate
      SlaPolicy.priority(None, Some(0.12), Some(false), Some(false)) shouldBe Expedite
      SlaPolicy.priority(None, None, Some(false), Some(true)) shouldBe Monitor
      SlaPolicy.priority(Some(0.0), None, Some(false), Some(false)) shouldBe Monitor
      SlaPolicy.priority(None, Some(0.12), None, None) shouldBe Monitor

  "SLA recalculation" should:
    "only shorten the deadline on escalation and start a full window from Monitor" in:
      val original = SlaPolicy.initial(Schedule, detected, detected)
      val day50 = detected.plus(50, DAYS)
      SlaPolicy.recalculate(original, Schedule, Immediate, detected, day50).deadline shouldBe Some(day50.plus(14, DAYS))
      val day85 = detected.plus(85, DAYS)
      SlaPolicy.recalculate(original, Schedule, Immediate, detected, day85).deadline shouldBe original.deadline
      val discretionary = SlaPolicy.initial(Monitor, detected, detected)
      SlaPolicy.recalculate(discretionary, Monitor, Expedite, detected, day50).deadline shouldBe Some(day50.plus(30, DAYS))

    "extend an unbreached deadline on downgrade while preserving an existing breach" in:
      val original = SlaPolicy.initial(Immediate, detected, detected)
      val day13 = detected.plus(13, DAYS)
      val day14 = detected.plus(14, DAYS)
      SlaPolicy.recalculate(original, Immediate, Expedite, detected, day13).deadline shouldBe Some(day13.plus(17, DAYS))
      val breached = SlaPolicy.recalculate(original, Immediate, Expedite, detected, day14)
      breached.deadline shouldBe original.deadline
      breached.breachedAt shouldBe original.deadline
      breached.breached shouldBe true
      SlaPolicy.recalculate(original, Immediate, Monitor, detected, day13).deadline shouldBe None

    "hold the recalculated balance while paused and restart the countdown on resume" in:
      val day50 = detected.plus(50, DAYS)
      val day60 = detected.plus(60, DAYS)
      val day70 = detected.plus(70, DAYS)
      val paused = SlaPolicy.pause(SlaPolicy.initial(Schedule, detected, detected), day50)
      val updated = SlaPolicy.recalculate(paused, Schedule, Immediate, detected, day60)
      updated.pausedAt shouldBe Some(day50)
      SlaPolicy.remaining(updated, day70).map(_.toDays) shouldBe Some(14L)
      SlaPolicy.resume(updated, day70).deadline shouldBe Some(day70.plus(14, DAYS))
