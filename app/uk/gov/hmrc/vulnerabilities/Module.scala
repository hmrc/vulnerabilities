/*
 * Copyright 2023 HM Revenue & Customs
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

package uk.gov.hmrc.vulnerabilities

import play.api.inject.{Binding, Module as PlayModule}
import play.api.{Configuration, Environment, Logger}
import uk.gov.hmrc.vulnerabilities.notification.{DeploymentHandler, SlugInfoHandler}
import uk.gov.hmrc.vulnerabilities.v2.notification.SlugInfoHandler as V2SlugInfoHandler
import uk.gov.hmrc.vulnerabilities.persistence.{ReportRepository, MongoReportRepository}
import uk.gov.hmrc.vulnerabilities.scheduler.{EpssKevUpdateScheduler, V2SlaScheduler, RefreshArtifactoryTokenScheduler, ReloadScheduler, TimelineScheduler, FixNotScannedScheduler}

import java.time.Clock
import uk.gov.hmrc.vulnerabilities.v2.service.*

class Module extends PlayModule:

  private val logger = Logger(getClass)

  private def ecsDeploymentsBindings(configuration: Configuration): Seq[Binding[_]] =
    if
      configuration.get[Boolean]("aws.sqs.enabled")
    then
      Seq(
        bind[DeploymentHandler].toSelf.eagerly()
      , bind[SlugInfoHandler  ].toSelf.eagerly()
      ) ++ Option.when(configuration.get[Boolean]("v2.ingestion.enabled"))(bind[V2SlugInfoHandler].toSelf.eagerly())
    else
      logger.warn("SQS handlers are disabled")
      Seq.empty

  override def bindings(environment: Environment, configuration: Configuration): Seq[Binding[_]] =
    Seq(
      bind[ReportRepository                ].to[MongoReportRepository]
    , bind[ReloadScheduler                 ].toSelf.eagerly()
    , bind[TimelineScheduler               ].toSelf.eagerly()
    , bind[FixNotScannedScheduler          ].toSelf.eagerly()
    , bind[RefreshArtifactoryTokenScheduler].toSelf.eagerly()
    , bind[V2SlaScheduler                  ].toSelf.eagerly()
    , bind[EpssKevUpdateScheduler          ].toSelf.eagerly()
    , bind[Clock                           ].toInstance(Clock.systemUTC())
    , bind[Crypto                          ].toSelf.eagerly()
    , bind[ArtifactCoverageVerifier        ].to[JfrogArtifactCoverageVerifier]
    , bind[InitialWorkflowPolicy           ].to[CalculatedInitialWorkflowPolicy]
    , bind[DependencyEvidenceService       ].to[CompileDependencyEvidenceService]
    ) ++
      ecsDeploymentsBindings(configuration)
