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

import javax.inject.{Inject, Singleton}
import uk.gov.hmrc.http.HeaderCarrier
import uk.gov.hmrc.vulnerabilities.connector.{ArtefactProcessorConnector, ServiceConfigsConnector}
import uk.gov.hmrc.vulnerabilities.model.{ArtefactName, RepoName}
import uk.gov.hmrc.vulnerabilities.util.DependencyGraphParser
import scala.concurrent.ExecutionContext
import uk.gov.hmrc.vulnerabilities.v2.model.ingestion.*
import scala.concurrent.Future

trait DependencyEvidenceService:
  def importedBy(findings: ScannerFindings)(using HeaderCarrier): Future[Either[IngestionFailure, Map[String, Seq[ImportedDependency]]]]

@Singleton
class CompileDependencyEvidenceService @Inject()(
  configs  : ServiceConfigsConnector,
  artefacts: ArtefactProcessorConnector
)(using ExecutionContext) extends DependencyEvidenceService:
  override def importedBy(findings: ScannerFindings)(using HeaderCarrier): Future[Either[IngestionFailure, Map[String, Seq[ImportedDependency]]]] =
    val context = findings.context
    val name = context.serviceName.asString
    for
      repos <- configs.artefactToRepos()
      repo  =  repos.find(_.artefactName == ArtefactName(name)).fold(RepoName(name))(_.repoName)
      meta  <- artefacts.getMetaArtefact(repo, context.appVersion)
    yield
      val graphs = meta.toSeq.flatMap(_.modules.flatMap(_.dependencyDotCompile)).map(DependencyGraphParser.parse)
      val evidence = findings.findings.map: finding =>
        val component = finding.component
        val parents = graphs.flatMap(_.arrows).collect:
          case arrow if arrow.to.group == component.group && arrow.to.version == component.installedVersion &&
            (arrow.to.artefact == component.artefact || arrow.to.scalaVersion.exists(version => s"${arrow.to.artefact}_$version" == component.artefact)) =>
            val parent = arrow.from
            val artefact = parent.artefact + parent.scalaVersion.fold("")(version => s"_$version")
            ImportedDependency(parent.group, artefact, parent.version, "compile")
        .distinct.sortBy(parent => (parent.group, parent.artefact, parent.version))
        finding.observationKey -> parents
      evidence.find(_._2.isEmpty) match
        case Some(_) => Left(IngestionFailure.DependencyEvidenceUnavailable("Compile dependency graph lacks a parent for a finding"))
        case None    => Right(evidence.toMap)
