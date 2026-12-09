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

import java.net.URI
import javax.inject.{Inject, Singleton}
import play.api.Configuration
import uk.gov.hmrc.crypto.Sensitive.SensitiveString
import uk.gov.hmrc.http.HeaderCarrier
import uk.gov.hmrc.vulnerabilities.model.{ArtifactoryToken, ServiceName, Version}
import uk.gov.hmrc.vulnerabilities.persistence.ArtifactoryTokenRepository
import uk.gov.hmrc.vulnerabilities.v2.persistence.ScanAttemptRepository
import uk.gov.hmrc.vulnerabilities.v2.model.ingestion.{IngestScan, IngestionFailure, ScanContext, WorkflowInitialisation}
import ScanTrigger.Result
import scala.concurrent.{ExecutionContext, Future}

@Singleton
class ScanTrigger @Inject()(
  configuration   : Configuration,
  tokens          : ArtifactoryTokenRepository,
  ingestion       : VulnerabilityIngestionService,
  internetExposure: InternetExposureService,
  reconciliation  : SlaReconciliationService,
  attempts        : ScanAttemptRepository
)(using ExecutionContext):
  private val enabled = configuration.get[Boolean]("v2.ingestion.enabled")

  def onSlugCreated(eventId: String, service: ServiceName, version: Version, slugUri: String)(using HeaderCarrier): Future[Result] =
    if !enabled then Future.successful(Result.Processed)
    else
      val runId = s"slug:$eventId"
      attempts.hasPublished(runId, service.asString, version.original).flatMap: published =>
        val publication =
          if published then Future.successful(Result.Processed)
          else publish(runId, service, version, slugUri)
        publication.flatMap:
          case Result.Retry => Future.successful(Result.Retry)
          case Result.Processed =>
            internetExposure.publicServices().flatMap: exposure =>
              reconciliation.reconcileScan(service.asString, version.original, exposure).map(_ => Result.Processed)

  private def publish(runId: String, service: ServiceName, version: Version, slugUri: String)(using HeaderCarrier): Future[Result] =
    val segments = URI.create(slugUri).getPath.split("/", -1)
      .dropWhile(segment => segment != "webstore" && segment != "webstore-local" && segment != "slugs-local")
    val artefact = segments.toList match
      case "webstore" :: path => ("webstore-local" :: path).mkString("/")
      case path              => path.mkString("/")
    val input = IngestScan(runId, ScanContext(service, version), artefact, WorkflowInitialisation.UsePolicy)
    tokens.get().flatMap: stored =>
      val token = stored.getOrElse(ArtifactoryToken(
        SensitiveString(configuration.get[String]("xray.fallback.accessToken")),
        SensitiveString(configuration.get[String]("xray.fallback.refreshToken"))
      ))
      ingestion.ingest(input)(token).flatMap: outcome =>
        outcome.result match
          case Left(IngestionFailure.NoArtefactsScanned) => Future.successful(Result.Retry)
          case Left(failure) =>
            Future.failed(new IllegalStateException(s"V2 ingest failed for ${service.asString} ${version.original}: ${failure.productPrefix}"))
          case Right(_) => Future.successful(Result.Processed)

object ScanTrigger:
  enum Result:
    case Processed, Retry
