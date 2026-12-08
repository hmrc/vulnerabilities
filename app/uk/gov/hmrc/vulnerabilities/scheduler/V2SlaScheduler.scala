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

package uk.gov.hmrc.vulnerabilities.scheduler

import javax.inject.{Inject, Singleton}
import org.apache.pekko.actor.ActorSystem
import play.api.Configuration
import play.api.inject.ApplicationLifecycle
import uk.gov.hmrc.http.HeaderCarrier
import uk.gov.hmrc.mongo.TimestampSupport
import uk.gov.hmrc.mongo.lock.{MongoLockRepository, ScheduledLockService}
import uk.gov.hmrc.vulnerabilities.v2.service.{InternetExposureService, SlaReconciliationService}
import scala.concurrent.ExecutionContext

@Singleton
class V2SlaScheduler @Inject()(
  configuration: Configuration,
  internetExposure: InternetExposureService,
  reconciliation: SlaReconciliationService,
  lockRepository: MongoLockRepository,
  timestampSupport: TimestampSupport
)(using ActorSystem, ApplicationLifecycle, ExecutionContext) extends SchedulerUtils:
  private val config = SchedulerConfig(configuration, "scheduler.v2-sla")
  private given HeaderCarrier = HeaderCarrier()
  private val lock = ScheduledLockService(lockRepository, "v2-sla-route-refresh", timestampSupport, config.interval)

  scheduleWithLock("V2 SLA refresh", config, lock):
    internetExposure.publicServices().flatMap(reconciliation.reconcileRoutes)
