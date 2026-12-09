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

trait ArtifactCoverageVerifier:
  def requiresArtifactStatus: Boolean = true
  def verify(input: ArtifactCoverageInput): Either[IngestionFailure, ScanCompletion]

@Singleton
class JfrogArtifactCoverageVerifier extends ArtifactCoverageVerifier:
  override val requiresArtifactStatus: Boolean = false

  override def verify(input: ArtifactCoverageInput): Either[IngestionFailure, ScanCompletion] =
    val status = input.reportStatus
    if status.status != "completed" || status.totalArtefacts < 0 || status.numberOfRows != input.report.rows.size then
      Left(IngestionFailure.CoverageRejected("Xray report status or row count was inconsistent"))
    else if status.totalArtefacts == 0 then
      Left(IngestionFailure.NoArtefactsScanned)
    else
      Right(ScanCompletion(reportSucceeded = true, artefactCoverageVerified = true))
