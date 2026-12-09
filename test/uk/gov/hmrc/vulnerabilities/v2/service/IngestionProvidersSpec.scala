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
import org.mockito.ArgumentMatchers.{eq as eqTo}
import org.mockito.Mockito.when
import org.scalatest.EitherValues
import org.scalatest.concurrent.{ScalaFutures, IntegrationPatience}
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import org.scalatestplus.mockito.MockitoSugar
import play.api.libs.json.Json
import uk.gov.hmrc.http.{HeaderCarrier, RequestId}
import uk.gov.hmrc.vulnerabilities.connector.{ArtefactProcessorConnector, ServiceConfigsConnector}
import uk.gov.hmrc.vulnerabilities.model.{RepoName, ServiceName, Version}
import uk.gov.hmrc.vulnerabilities.v2.model.deployment.*
import uk.gov.hmrc.vulnerabilities.v2.model.ingestion.*
import uk.gov.hmrc.vulnerabilities.v2.model.ingestion.IngestionFailure.*
import uk.gov.hmrc.vulnerabilities.v2.model.xray.{XrayArtifactStatus, XrayReport}
import uk.gov.hmrc.vulnerabilities.v2.support.*
import scala.concurrent.{ExecutionContext, Future}
import scala.util.Using

class IngestionProvidersSpec extends AnyWordSpec with Matchers with EitherValues with ScalaFutures with IntegrationPatience with MockitoSugar:
  private val context = ScanContext(ServiceName("example-service"), Version("1.8.0"))
  private val path = "webstore-local/example-service/example-service_1.8.0_0.5.2.tgz"
  private val report = Using.resource(getClass.getResourceAsStream("/xray-v2/maven-multiple-cves.json"))(s =>
    Json.parse(s.readAllBytes()).as[XrayReport])
  private val findings = XrayFindingMapper.map(report, context).value
  private val status = XrayArtifactStatus(XrayArtifactStatus.Status("DONE", Some(Instant.parse("2026-10-21T12:00:00Z"))),
    Some(XrayArtifactStatus.Details(Some(XrayArtifactStatus.Status("DONE", None)))))
  private val input = ArtifactCoverageInput(IngestScan("controlled-run", context, path, WorkflowInitialisation.UsePolicy),
    1234, XrayReport.ReportStatus("completed", 1, 1), report, Some(status))

  "Production coverage verifier" should:
    "accept completed reports that scanned an artefact, including a clean report" in:
      val verifier = JfrogArtifactCoverageVerifier()
      verifier.verify(input).value shouldBe ScanCompletion(true, true)
      verifier.verify(input.copy(report = XrayReport(None, Seq.empty),
        reportStatus = XrayReport.ReportStatus("completed", 0, 1))).value shouldBe ScanCompletion(true, true)

    "reject zero artefacts and mismatched row counts" in:
      val verifier = JfrogArtifactCoverageVerifier()
      verifier.verify(input.copy(report = XrayReport(None, Seq.empty),
        reportStatus = XrayReport.ReportStatus("completed", 0, 0))).left.value shouldBe NoArtefactsScanned
      verifier.verify(input.copy(reportStatus = XrayReport.ReportStatus("completed", 2, 1)))
        .left.value shouldBe a[CoverageRejected]

  "Controlled test coverage verifier" should:
    "verify one raw row containing two CVEs and a genuinely verified empty report" in:
      val verifier = ControlledArtifactCoverageVerifier()
      verifier.register(1234, ControlledReportEvidence(context, path, 1))
      verifier.verify(input).value shouldBe ScanCompletion(true, true)
      findings.findings should have size 2
      verifier.register(1235, ControlledReportEvidence(context, path, 0))
      verifier.verify(input.copy(reportId = 1235, report = XrayReport(None, Seq.empty),
        reportStatus = XrayReport.ReportStatus("completed", 0, 1))).isRight shouldBe true

    Seq(
      "wrong report ID" -> input.copy(reportId = 999),
      "wrong artefact" -> input.copy(request = input.request.copy(expectedArtefact = "webstore-local/other.tgz")),
      "wrong application" -> input.copy(request = input.request.copy(context = context.copy(appVersion = Version("other")))),
      "pending report" -> input.copy(reportStatus = XrayReport.ReportStatus("pending", 1, 1)),
      "failed report" -> input.copy(reportStatus = XrayReport.ReportStatus("failed", 1, 1)),
      "zero artefacts" -> input.copy(reportStatus = XrayReport.ReportStatus("completed", 1, 0)),
      "wrong raw count" -> input.copy(reportStatus = XrayReport.ReportStatus("completed", 2, 1)),
      "missing SCA" -> input.copy(artifactStatus = Some(status.copy(details = None))),
      "wrong export path" -> input.copy(report = report.copy(rows = report.rows.map(_.copy(path = "other"))))
    ).foreach { (name, invalid) =>
      s"reject $name rather than dropping uncertain findings" in:
        val verifier = ControlledArtifactCoverageVerifier()
        verifier.register(1234, ControlledReportEvidence(context, path, 1))
        verifier.verify(invalid).left.value shouldBe a[CoverageRejected]
    }

  "Workflow policy boundary" should:
    "return typed production unavailability without inventing values" in:
      val ctx = InitialWorkflowContext(context, findings.findings.head, Instant.parse("2026-10-21T12:00:00Z"))
      UnavailableInitialWorkflowPolicy().initialValues(ctx).left.value shouldBe
        ScanPublicationError.WorkflowPolicyUnavailable("CVE-2026-0001")
      val policy = CalculatedInitialWorkflowPolicy()
      val values = policy.initialValues(ctx.copy(finding = ctx.finding.copy(cvss = Some(8.1)))).value
      values.priority shouldBe Priority.Expedite
      values.state shouldBe OccurrenceState.actionable
      values.sla.deadline shouldBe Some(ctx.observedAt.plusSeconds(30L * 86400))
      values.synthetic shouldBe false

  "Dependency evidence boundary" should:
    given carrier: HeaderCarrier = HeaderCarrier(requestId = Some(RequestId("dependency-evidence-test")))

    "distinguish unavailable source from explicit known empty and known nonempty fixture values" in:
      val fixture = FixtureDependencyEvidenceService()
      fixture.importedBy(findings).futureValue.left.value shouldBe a[DependencyEvidenceUnavailable]
      fixture.values += "CVE-2026-0002" -> Seq(ImportedDependency("parent", "library", "1", "compile"))
      val actual = fixture.importedBy(findings).futureValue.value
      actual("CVE-2026-0001") shouldBe empty
      actual("CVE-2026-0002") should have size 1

    "return an empty parent list for each finding when Artefact Processor has no dependency graph" in:
      given ExecutionContext = ExecutionContext.global
      val configs = mock[ServiceConfigsConnector]
      val artefacts = mock[ArtefactProcessorConnector]
      when(configs.artefactToRepos()(using carrier)).thenReturn(Future.successful(Seq.empty))
      when(artefacts.getMetaArtefact(RepoName(eqTo(context.serviceName.asString)), eqTo(context.appVersion))(using eqTo(carrier)))
        .thenReturn(Future.successful(None))

      CompileDependencyEvidenceService(configs, artefacts).importedBy(findings).futureValue.value shouldBe
        findings.findings.map(_.observationKey -> Seq.empty).toMap

    "use JAR filenames only as a fallback and reject matches to multiple dependencies" in:
      given ExecutionContext = ExecutionContext.global
      val configs = mock[ServiceConfigsConnector]
      val artefacts = mock[ArtefactProcessorConnector]
      when(configs.artefactToRepos()(using carrier)).thenReturn(Future.successful(Seq.empty))

      val graph = """digraph "example" {
                    | "parent:first:1" -> "actual.group:example-lib_3:2.4.0"
                    | "parent:second:1" -> "actual.group:example-lib_3:2.4.0"
                    | "parent:third:1" -> "other.group:example-lib_3:2.4.0"
                    |}""".stripMargin
      val module = ArtefactProcessorConnector.MetaArtefact.Module(Some(graph))
      when(artefacts.getMetaArtefact(RepoName(eqTo(context.serviceName.asString)), eqTo(context.appVersion))(using eqTo(carrier)))
        .thenReturn(Future.successful(Some(ArtefactProcessorConnector.MetaArtefact(Seq(module)))))

      val provider = CompileDependencyEvidenceService(configs, artefacts)
      val finding = findings.findings.head
      val expectedParents = Seq(ImportedDependency("parent", "first", "1", "compile"),
        ImportedDependency("parent", "second", "1", "compile"))

      def lookup(component: MavenComponent, jar: String) =
        val observation = finding.copy(component = component,
          sources = finding.sources.map(_.copy(componentPhysicalPath = s"lib/$jar")))
        provider.importedBy(findings.copy(findings = Seq(observation))).futureValue.map(_(observation.observationKey))

      val exact = MavenComponent("actual.group", "example-lib_3", "2.4.0")
      val mismatch = exact.copy(group = "scanner.group")
      lookup(exact, "other.group.example-lib_3-2.4.0.jar").value shouldBe expectedParents
      lookup(mismatch, "actual.group.example-lib_3-2.4.0.jar").value shouldBe expectedParents
      lookup(mismatch, "example-lib_3-2.4.0.jar").value shouldBe empty
      lookup(mismatch, "missing-lib-2.4.0.jar").value shouldBe empty
