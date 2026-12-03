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

import javax.inject.Singleton
import uk.gov.hmrc.vulnerabilities.v2.model.ingestion.*
import uk.gov.hmrc.vulnerabilities.v2.model.deployment.OccurrenceState

trait InitialWorkflowPolicy:
  def initialValues(context: InitialWorkflowContext): Either[ScanPublicationError, InitialWorkflowValues]

@Singleton
class UnavailableInitialWorkflowPolicy extends InitialWorkflowPolicy:
  override def initialValues(context: InitialWorkflowContext): Either[ScanPublicationError, InitialWorkflowValues] =
    Left(ScanPublicationError.WorkflowPolicyUnavailable(context.finding.vulnerabilityId))

@Singleton
class CalculatedInitialWorkflowPolicy extends InitialWorkflowPolicy:
  override def initialValues(context: InitialWorkflowContext): Either[ScanPublicationError, InitialWorkflowValues] =
    val priority = SlaPolicy.priority(context.finding.cvss, context.epss, context.kev, context.internetFacing)
    val sla = SlaPolicy.initial(priority, context.observedAt, context.observedAt)
    Right(InitialWorkflowValues(priority, OccurrenceState.actionable, sla))
