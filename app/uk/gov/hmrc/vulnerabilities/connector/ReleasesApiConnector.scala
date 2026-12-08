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

package uk.gov.hmrc.vulnerabilities.connector

import javax.inject.{Inject, Singleton}
import play.api.libs.functional.syntax.*
import play.api.libs.json.{JsValue, Reads, __}
import scala.concurrent.{ExecutionContext, Future}
import uk.gov.hmrc.http.{HeaderCarrier, StringContextOps}
import uk.gov.hmrc.http.HttpReads.Implicits.*
import uk.gov.hmrc.http.client.HttpClientV2
import uk.gov.hmrc.play.bootstrap.config.ServicesConfig

@Singleton
class ReleasesApiConnector @Inject()(
  servicesConfig: ServicesConfig,
  httpClient    : HttpClientV2
)(using ExecutionContext):
  import ReleasesApiConnector.apiServiceReads

  private val baseUrl = servicesConfig.baseUrl("releases-api")

  def publicApiServices()(using HeaderCarrier): Future[Set[String]] =
    publishedServices("production").zip(publishedServices("externaltest")).map(_ ++ _)

  private def publishedServices(environment: String)(using HeaderCarrier): Future[Set[String]] =
    httpClient
      .get(url"$baseUrl/releases-api/apis/$environment")
      .execute[JsValue]
      .map(_.as[Seq[ReleasesApiConnector.ApiService]](Reads.seq(apiServiceReads))
        .collect { case api if !api.awaitingApproval => api.serviceName }.toSet)

object ReleasesApiConnector:
  private case class ApiService(serviceName: String, awaitingApproval: Boolean)

  private val apiServiceReads: Reads[ApiService] =
    ( (__ \ "serviceName"     ).read[String]
    ~ (__ \ "awaitingApproval").read[Boolean]
    )(ApiService.apply)
