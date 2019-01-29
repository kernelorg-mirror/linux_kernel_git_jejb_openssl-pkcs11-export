/*
 * exported pkcs11 functions for the software token
 *
 * Copyright (C) 2019 James.Bottomley@HansenPartnership.com
 *
 * SPDX-License-Identifier: LGPL-2.1-only
 */

#include <string.h>
#include <stdio.h>

#include <opencryptoki/pkcs11.h>

#include "openssl-pkcs11.h"

/* according to PKCS11 attribute values have to be space padded */
#define min(x, y) ((x) < (y)?(x):(y))
#define ATTRIB(x, y) do {				\
	memset(x, ' ', sizeof(x));			\
	memcpy(x, y, min(strlen(y), sizeof(x)));	\
} while(0)

static CK_FUNCTION_LIST module_functions;

CK_RV
C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list)
{
	if (!list)
		return CKR_ARGUMENTS_BAD;

	*list = &module_functions;

	return CKR_OK;
}

CK_RV
C_Initialize(CK_VOID_PTR args)
{
	if (!args) {
		/* args communicate threading information, just say we
		 * can't do threading */
		return CKR_CANT_LOCK;
	}
	parse_ini_file();

	return CKR_OK;
}

CK_RV
C_Finalize(CK_VOID_PTR dummy)
{
	free_ini_file();

	return CKR_OK;
}

CK_RV
C_GetInfo(CK_INFO_PTR info)
{
	if (!info)
		return CKR_ARGUMENTS_BAD;

	memset(info, 0, sizeof(info));
	/* conform to pkcs11 spec version 2.20 */
	info->cryptokiVersion.major = 2;
	info->cryptokiVersion.minor = 20;

	info->libraryVersion.major = LIBRARY_VERSION_MAJOR;
	info->libraryVersion.minor = LIBRARY_VERSION_MINOR;
	info->flags = 0;
	ATTRIB(info->manufacturerID,
	       cache_get_default(GLOBAL_SECTION, "manufacturer id",
				 PACKAGE_NAME));
	ATTRIB(info->libraryDescription,
	       cache_get_default(GLOBAL_SECTION, "library description",
				 PACKAGE_STRING));

	return CKR_OK;
}

/*
 * Each non global section corresponds to a key slot.  We number the
 * slots from 1...n because slot 0 would be the global section
 */
CK_RV
C_GetSlotList(CK_BBOOL present, CK_SLOT_ID_PTR list, CK_ULONG_PTR count)
{
	int c = cache_get_sections(), i;

	if (list)
		for (i = 1; i < c; i++)
			*list++ = i;
	if (count)
		*count = c - 1;

	return CKR_OK;
}

CK_RV
C_GetTokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info)
{
	const char *section;
	int count = cache_get_sections();

	if (!info)
		return CKR_ARGUMENTS_BAD;
	if (slot < 1 || slot > count)
		return CKR_ARGUMENTS_BAD;

	memset(info, 0, sizeof(*info));
	section = cache_get_section(slot);

	ATTRIB(info->manufacturerID, PACKAGE_NAME);
	ATTRIB(info->model, PACKAGE_VERSION);
	ATTRIB(info->label, section);

	info->flags = CKF_LOGIN_REQUIRED|CKF_TOKEN_INITIALIZED;

	return CKR_OK;
}

CK_RV
C_GetSlotInfo(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info)
{
	if (!info)
		return CKR_ARGUMENTS_BAD;
	memset(info, 0, sizeof(*info));
	info->firmwareVersion.major = LIBRARY_VERSION_MAJOR;
	info->firmwareVersion.minor = LIBRARY_VERSION_MINOR;

	info->hardwareVersion.major = LIBRARY_VERSION_MAJOR;
	info->hardwareVersion.minor = LIBRARY_VERSION_MINOR;
	info->flags = 0;
	ATTRIB(info->manufacturerID,
	       cache_get_default(GLOBAL_SECTION, "manufacturer id",
				 PACKAGE_NAME));
	ATTRIB(info->slotDescription,
	       cache_get_default(GLOBAL_SECTION, "slot description",
				 PACKAGE_STRING));
	info->flags = CKF_TOKEN_PRESENT;

	return CKR_OK;
}

static int session_count = 0;

CK_RV C_OpenSession(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app,
		    CK_NOTIFY notify, CK_SESSION_HANDLE_PTR handle)
{
	if (!handle)
		return CKR_ARGUMENTS_BAD;
	if (slot >  cache_get_sections() - 1)
		return CKR_ARGUMENTS_BAD;
	if (session_count)
		return CKR_SESSION_COUNT;
	session_count++;
	*handle = slot;

	return CKR_OK;
}

CK_RV
C_CloseSession(CK_SESSION_HANDLE handle)
{
	session_count--;
	return CKR_OK;
}

static void attr_long_from_cache(int sec, CK_ATTRIBUTE_PTR attr, const char *key)
{
	int len = 0;
	const char *value = cache_get_by_secnum(sec, key, &len);

	if (len != CACHE_INT) {
		attr->ulValueLen = 0;
		return;
	}

	if (attr->pValue)
		*((CK_LONG *)attr->pValue) = (unsigned long)value;
	attr->ulValueLen = sizeof(CK_LONG);
}

static void attr_bool_from_cache(int sec, CK_ATTRIBUTE_PTR attr,
				 const char *key)
{
	int len = 0;
	const char *value = cache_get_by_secnum(sec, key, &len);

	if (len != CACHE_INT) {
		/* all booleans return false from not found */
		value = (const char *)0;
	}

	if (attr->pValue)
		*((CK_BYTE *)attr->pValue) = (unsigned long)value;
	attr->ulValueLen = sizeof(CK_BYTE);
}

static void attr_from_cache(int sec, CK_ATTRIBUTE_PTR attr, const char *key)
{
	int len;
	const char *value = cache_get_by_secnum(sec, key, &len);

	if (!value) {
		attr->ulValueLen = 0;
		return;
	}

	if (attr->pValue)
		memcpy(attr->pValue, value, len);
	attr->ulValueLen = len;
}

static void
getattribute(unsigned long obj, CK_ATTRIBUTE_PTR attr)
{
	int sec = obj >> 1;
	int len;

	switch (attr->type) {
	case CKA_CLASS:
		if (attr->pValue)
			*((CK_OBJECT_CLASS *)attr->pValue) = (obj & 1) ? CKO_PRIVATE_KEY : CKO_PUBLIC_KEY;
		attr->ulValueLen = sizeof(CK_OBJECT_CLASS);
		break;
	case CKA_ID:
		attr_from_cache(sec, attr, "id");
		break;
	case CKA_LABEL: {
		const char *val;
		int len;

		val = cache_get_by_secnum(sec, "label", &len);
		if (!val) {
			val = cache_get_section(sec);
			len = strlen(val);
		}
		if (attr->pValue)
			memcpy(attr->pValue, val, len);
		attr->ulValueLen = len;
		break;
	}

#define X(x, s, f)			\
	case x:				\
		f(sec, attr, s);	\
		break
#define Xa(x) X(x, #x, attr_from_cache)
#define Xl(x) X(x, #x, attr_long_from_cache)
#define Xb(x) X(x, #x, attr_bool_from_cache)

		Xa(CKA_MODULUS);
		Xa(CKA_PUBLIC_EXPONENT);
		Xl(CKA_MODULUS_BITS);
		Xl(CKA_KEY_TYPE);
		Xb(CKA_TOKEN);
		Xb(CKA_WRAP);
		Xb(CKA_UNWRAP);
		Xb(CKA_TRUSTED);
		Xb(CKA_SENSITIVE);
		Xb(CKA_EXTRACTABLE);
		Xb(CKA_ALWAYS_AUTHENTICATE);
		Xb(CKA_ENCRYPT);
		Xb(CKA_VERIFY);
		Xb(CKA_PRIVATE);
	default:
		attr->ulValueLen = 0;
		break;
	}
}

static int cur_find = -1;

CK_RV
C_FindObjectsInit(CK_SESSION_HANDLE handle, CK_ATTRIBUTE_PTR template,
		  CK_ULONG count)
{
	int i;
	CK_ATTRIBUTE attr;
	char *buf[1024];
	int obj = handle<<1;

	attr.pValue = buf;
	cur_find = -1;

	for (i = 0; i < count; i++) {
		attr.type = template[i].type;
		getattribute(obj, &attr);
		if (attr.ulValueLen != template[i].ulValueLen ||
		    memcmp(attr.pValue, template[i].pValue, attr.ulValueLen) != 0)
			goto fail;
	}
	cur_find = 0;
 fail:
	return CKR_OK;
}

CK_RV
C_FindObjects(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE_PTR objs,
	      CK_ULONG max, CK_ULONG_PTR count)
{
	if (max && cur_find == 0) {
		*count = 1;
		objs[0] = handle<<1;
	} else {
		*count = 0;
	}
	cur_find++;

	return CKR_OK;
}

CK_RV
C_FindObjectsFinal(CK_SESSION_HANDLE handle)
{
	cur_find = -1;
	return CKR_OK;
}

CK_RV
C_GetAttributeValue(CK_SESSION_HANDLE handle, CK_OBJECT_HANDLE obj,
		    CK_ATTRIBUTE_PTR attr, CK_ULONG count)
{
	int i;

	if (obj >> 1 != handle && handle >= cache_get_sections())
		return CKR_ARGUMENTS_BAD;

	for (i = 0; i < count; i++) {
		getattribute(obj, &attr[i]);
	}

	return CKR_OK;
}

static CK_FUNCTION_LIST module_functions = {
	.C_GetFunctionList = C_GetFunctionList,
	.C_Initialize = C_Initialize,
	.C_Finalize = C_Finalize,
	.C_GetInfo = C_GetInfo,
	.C_GetSlotList = C_GetSlotList,
	.C_GetTokenInfo = C_GetTokenInfo,
	.C_GetSlotInfo = C_GetSlotInfo,
	.C_OpenSession = C_OpenSession,
	.C_CloseSession = C_CloseSession,
	.C_FindObjectsInit = C_FindObjectsInit,
	.C_FindObjects = C_FindObjects,
	.C_FindObjectsFinal = C_FindObjectsFinal,
	.C_GetAttributeValue = C_GetAttributeValue,
};
