/*
 * Copyright (Change Date see Readme), gematik GmbH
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
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 */

package de.gematik.idp.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import de.gematik.idp.crypto.model.PkiIdentity;
import de.gematik.idp.tests.PkiKeyResolver;
import java.util.Map;
import kong.unirest.core.ObjectMapper;
import kong.unirest.core.UnirestInstance;
import lombok.SneakyThrows;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(PkiKeyResolver.class)
@ExtendWith(MockitoExtension.class)
class AuthenticatorClientTest {

  @Mock UnirestInstance unirestInstance;

  AuthenticatorClient authenticatorClient;
  PkiIdentity pkiIdentity;

  @BeforeEach
  void setUp(final PkiIdentity ecc) {
    authenticatorClient = Mockito.spy(new AuthenticatorClient(unirestInstance));
    pkiIdentity = ecc;
  }

  @Test
  void jsonMapperWriteValue_ok() {
    final AuthenticatorClient client = new AuthenticatorClient();
    final ObjectMapper mapper = client.unirestInstance().config().getObjectMapper();

    final String json = mapper.writeValue(Map.of("purpose", 42));
    assertThat(json).contains("{\"purpose\":42}");
  }

  @SneakyThrows
  @Test
  void jsonMapperWriteValue_exceptionIsHandled() {

    final AuthenticatorClient client = new AuthenticatorClient();
    final ObjectMapper mapper = client.unirestInstance().config().getObjectMapper();

    // Create an object whose serialization will throw an exception
    final Object obj =
        new Object() {
          public String getValue() {
            throw new RuntimeException("boom");
          }
        };

    final IdpClientRuntimeException ex =
        assertThrows(IdpClientRuntimeException.class, () -> mapper.writeValue(obj));

    assertThat(ex).hasMessage("Failed to serialize to JSON");
    assertThat(ex).hasRootCauseMessage("boom");
  }
}
