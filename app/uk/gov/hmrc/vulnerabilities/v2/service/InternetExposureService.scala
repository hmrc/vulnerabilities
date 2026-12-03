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
import play.api.Logging
import scala.concurrent.{ExecutionContext, Future}
import scala.util.control.NonFatal
import uk.gov.hmrc.http.HeaderCarrier
import uk.gov.hmrc.vulnerabilities.connector.{ReleasesApiConnector, ServiceConfigsConnector}

@Singleton
class InternetExposureService @Inject()(
  serviceConfigs: ServiceConfigsConnector,
  releasesApi   : ReleasesApiConnector
)(using ExecutionContext) extends Logging:
  def publicServices()(using HeaderCarrier): Future[Option[Set[String]]] =
    serviceConfigs.publicFrontendServices().zip(releasesApi.publicApiServices())
      .map((frontends, apis) => Some(frontends ++ apis))
      .recover:
        case NonFatal(error) =>
          logger.warn("Internet exposure lookup failed, retaining previous exposure values", error)
          None
