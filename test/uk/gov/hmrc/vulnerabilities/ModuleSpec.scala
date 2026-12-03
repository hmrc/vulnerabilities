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

import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import play.api.{Configuration, Environment}
import uk.gov.hmrc.vulnerabilities.notification.SlugInfoHandler
import uk.gov.hmrc.vulnerabilities.v2.notification.SlugInfoHandler as V2SlugInfoHandler

class ModuleSpec extends AnyWordSpec with Matchers:
  private def consumers(sqsEnabled: Boolean, v2Enabled: Boolean): Seq[Class[?]] =
    new Module().bindings(Environment.simple(), Configuration(
      "aws.sqs.enabled"       -> sqsEnabled,
      "v2.ingestion.enabled" -> v2Enabled
    )).map(_.key.clazz)

  "Slug consumer bindings" should:
    "bind the v1 consumer without requiring a v2 queue URL when v2 ingestion is disabled" in:
      val bindings = consumers(sqsEnabled = true, v2Enabled = false)
      bindings should contain (classOf[SlugInfoHandler])
      bindings should not contain classOf[V2SlugInfoHandler]

    "bind the separate v2 consumer when SQS and v2 ingestion are both enabled" in:
      consumers(sqsEnabled = true, v2Enabled = true) should contain (classOf[V2SlugInfoHandler])

    "skip the v2 consumer when SQS is disabled" in:
      consumers(sqsEnabled = false, v2Enabled = true) should not contain classOf[V2SlugInfoHandler]
