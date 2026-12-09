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
import play.api.Logger
import uk.gov.hmrc.http.HeaderCarrier
import uk.gov.hmrc.vulnerabilities.connector.{ArtefactProcessorConnector, ServiceConfigsConnector}
import uk.gov.hmrc.vulnerabilities.model.{ArtefactName, RepoName}
import uk.gov.hmrc.vulnerabilities.util.DependencyGraphParser
import uk.gov.hmrc.vulnerabilities.util.DependencyGraphParser.Node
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
  private val logger = Logger(getClass)
  private val jarPath = raw".*/([^/]+)\.jar.*".r

  private def artefactName(node: Node): String =
    node.artefact + node.scalaVersion.fold("")(version => s"_$version")

  override def importedBy(findings: ScannerFindings)(using HeaderCarrier): Future[Either[IngestionFailure, Map[String, Seq[ImportedDependency]]]] =
    val context = findings.context
    val name = context.serviceName.asString
    for
      repos <- configs.artefactToRepos()
      repo  =  repos.find(_.artefactName == ArtefactName(name)).fold(RepoName(name))(_.repoName)
      meta  <- artefacts.getMetaArtefact(repo, context.appVersion)
    yield
      val graphs = meta.toSeq.flatMap(_.modules.flatMap(_.dependencyDotCompile)).map(DependencyGraphParser.parse)
      val arrows = graphs.flatMap(_.arrows)
      val evidence = findings.findings.map: finding =>
        val component = finding.component
        val exact = arrows.filter: arrow =>
          val child = arrow.to
          child.group == component.group && child.version == component.installedVersion &&
            (child.artefact == component.artefact || artefactName(child) == component.artefact)

        val matches =
          if exact.nonEmpty then exact
          else
            val jars = finding.sources.flatMap: source =>
              source.componentPhysicalPath match
                case jarPath(filename) => Some(filename)
                case _                 => None
            arrows.filter: arrow =>
              val child = arrow.to
              val filename = s"${artefactName(child)}-${child.version}"
              jars.contains(filename) || jars.contains(s"${child.group}.$filename")

        val ambiguous = exact.isEmpty && matches.map(_.to).distinct.size > 1
        val parents =
          if ambiguous then Seq.empty
          else matches.map: arrow =>
            val parent = arrow.from
            ImportedDependency(parent.group, artefactName(parent), parent.version, "compile")
          .distinct.sortBy(parent => (parent.group, parent.artefact, parent.version))

        if parents.isEmpty then
          val result = if ambiguous then "ambiguous-jar-match" else "unmatched"
          logger.warn(s"stage=dependencies result=$result service=$name appVersion=${context.appVersion.original} " +
            s"repo=${repo.asString} metadataFound=${meta.isDefined} compileGraphs=${graphs.size} " +
            s"vulnerabilityId=${finding.vulnerabilityId} component=${component.group}:${component.artefact}:${component.installedVersion}")
        finding.observationKey -> parents
      evidence.find(_._2.isEmpty) match
        case Some(_) => Left(IngestionFailure.DependencyEvidenceUnavailable("Compile dependency graph lacks a parent for a finding"))
        case None    => Right(evidence.toMap)
