/*
* Wire
* Copyright (C) 2016 Wire Swiss GmbH
*
* This program is free software: you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation, either version 3 of the License, or
* (at your option) any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
* GNU General Public License for more details.
*
* You should have received a copy of the GNU General Public License
* along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include <re.h>
#include <rew.h>
#include "avs_log.h"
#include "avs_uuid.h"
#include "avs_zapi.h"
#include "priv_reflow.h"

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/err.h>


int dtls_print_sha256_fingerprint(struct re_printf *pf, const struct tls *tls)
{
	uint8_t md[32];
	unsigned int i;
	int err = 0;

	if (!tls)
		return EINVAL;

	err = tls_fingerprint(tls, TLS_FINGERPRINT_SHA256, md, sizeof(md));
	if (err)
		return err;

	for (i=0; i<sizeof(md); i++) {
		err |= re_hprintf(pf, "%s%02X", i==0 ? "" : ":", md[i]);
	}

	return err;
}



/*
 * Generate a self-signed ECDSA P-256 certificate for DTLS and install it
 * on the context. Peers authenticate it by the SDP fingerprint only.
 *
 * Built with the TLS library sftd links (BoringSSL, or OpenSSL with
 * make OPENSSL=1), and handed to libre as DER, so it doesn't depend on
 * libre's private struct tls like avs cert_tls_set_selfsigned_ecdsa().
 */
int dtls_set_selfsigned_ecdsa(struct tls *tls)
{
	const char *cn = "ztest@wire.com";
	EVP_PKEY_CTX *kctx = NULL;
	EVP_PKEY *key = NULL;
	X509 *cert = NULL;
	X509_NAME *subj = NULL;
	uint8_t *cert_der = NULL, *key_der = NULL;
	int cert_len = 0, key_len = 0;
	int err = ENOMEM;

	if (!tls)
		return EINVAL;

	kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	if (!kctx ||
	    EVP_PKEY_keygen_init(kctx) <= 0 ||
	    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx,
						   NID_X9_62_prime256v1) <= 0 ||
	    EVP_PKEY_keygen(kctx, &key) <= 0) {
		warning("dtls: EC key generation failed\n");
		goto out;
	}

	cert = X509_new();
	subj = X509_NAME_new();
	if (!cert || !subj)
		goto out;

	if (!X509_set_version(cert, 2) ||
	    !ASN1_INTEGER_set(X509_get_serialNumber(cert), rand_u32()))
		goto out;

	if (!X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC,
					(const unsigned char *)cn,
					(int)str_len(cn), -1, 0) ||
	    !X509_set_issuer_name(cert, subj) ||
	    !X509_set_subject_name(cert, subj))
		goto out;

	if (!X509_gmtime_adj(X509_getm_notBefore(cert), -3600*24*365) ||
	    !X509_gmtime_adj(X509_getm_notAfter(cert),   3600*24*365*10))
		goto out;

	if (!X509_set_pubkey(cert, key) ||
	    !X509_sign(cert, key, EVP_sha256()))
		goto out;

	cert_len = i2d_X509(cert, &cert_der);
	key_len  = i2d_PrivateKey(key, &key_der);
	if (cert_len <= 0 || key_len <= 0)
		goto out;

	err = tls_set_certificate_der(tls, TLS_KEYTYPE_EC,
				      cert_der, (size_t)cert_len,
				      key_der, (size_t)key_len);
	if (err)
		warning("dtls: failed to set certificate (%m)\n", err);

 out:
	if (key_der) {
		OPENSSL_cleanse(key_der, (size_t)key_len);
		OPENSSL_free(key_der);
	}
	OPENSSL_free(cert_der);
	X509_NAME_free(subj);
	X509_free(cert);
	EVP_PKEY_free(key);
	EVP_PKEY_CTX_free(kctx);
	if (err)
		ERR_clear_error();

	return err;
}
