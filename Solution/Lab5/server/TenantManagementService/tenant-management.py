# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

import os
import json
import boto3
from boto3.dynamodb.conditions import Key
import urllib.parse
import utils
from botocore.exceptions import ClientError
import logger
import requests
import metrics_manager
import auth_manager

from aws_lambda_powertools import Tracer
tracer = Tracer()

region = os.environ['AWS_REGION']

dynamodb = boto3.resource('dynamodb')
table_tenant_details = dynamodb.Table('ServerlessSaaS-TenantDetails')

# Security: Maximum payload size (1MB) to prevent DoS attacks
MAX_PAYLOAD_SIZE = 1024 * 1024

def validate_tenant_schema(data):
    """
    Validates tenant data structure and types to prevent type confusion attacks.
    
    Security improvements:
    - Validates expected fields and types
    - Prevents unexpected object instantiation
    - Sanitizes input data
    """
    required_fields = ['tenantId', 'tenantName', 'tenantAddress', 'tenantEmail', 'tenantPhone', 'tenantTier']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types to prevent type confusion
    if not isinstance(data['tenantId'], str):
        raise ValueError("Field 'tenantId' must be a string")
    if not isinstance(data['tenantName'], str):
        raise ValueError("Field 'tenantName' must be a string")
    if not isinstance(data['tenantAddress'], str):
        raise ValueError("Field 'tenantAddress' must be a string")
    if not isinstance(data['tenantEmail'], str):
        raise ValueError("Field 'tenantEmail' must be a string")
    if not isinstance(data['tenantPhone'], str):
        raise ValueError("Field 'tenantPhone' must be a string")
    if not isinstance(data['tenantTier'], str):
        raise ValueError("Field 'tenantTier' must be a string")
    
    # Sanitize: only return validated fields
    return {
        'tenantId': str(data['tenantId']),
        'tenantName': str(data['tenantName']),
        'tenantAddress': str(data['tenantAddress']),
        'tenantEmail': str(data['tenantEmail']),
        'tenantPhone': str(data['tenantPhone']),
        'tenantTier': str(data['tenantTier'])
    }

def validate_tenant_update_schema(data):
    """
    Validates tenant update data structure and types.
    """
    required_fields = ['tenantName', 'tenantAddress', 'tenantEmail', 'tenantPhone', 'tenantTier']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types to prevent type confusion
    if not isinstance(data['tenantName'], str):
        raise ValueError("Field 'tenantName' must be a string")
    if not isinstance(data['tenantAddress'], str):
        raise ValueError("Field 'tenantAddress' must be a string")
    if not isinstance(data['tenantEmail'], str):
        raise ValueError("Field 'tenantEmail' must be a string")
    if not isinstance(data['tenantPhone'], str):
        raise ValueError("Field 'tenantPhone' must be a string")
    if not isinstance(data['tenantTier'], str):
        raise ValueError("Field 'tenantTier' must be a string")
    
    # Sanitize: only return validated fields
    return {
        'tenantName': str(data['tenantName']),
        'tenantAddress': str(data['tenantAddress']),
        'tenantEmail': str(data['tenantEmail']),
        'tenantPhone': str(data['tenantPhone']),
        'tenantTier': str(data['tenantTier'])
    }

def parse_and_validate_json(event, schema_validator):
    """
    Safely parses and validates JSON payload.
    
    Security improvements:
    - Validates payload size before parsing
    - Handles malformed JSON gracefully
    - Validates against schema
    - Prevents type confusion attacks
    """
    try:
        # Security: Check payload size to prevent DoS through large payloads
        body = event.get('body', '')
        if len(body) > MAX_PAYLOAD_SIZE:
            raise ValueError(f"Payload size exceeds maximum allowed size of {MAX_PAYLOAD_SIZE} bytes")
        
        # Security: Parse JSON safely without object_hook
        data = json.loads(body)
        
        # Security: Validate schema and sanitize data
        validated_data = schema_validator(data)
        
        return validated_data
        
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON format: {str(e)}")
        raise ValueError(f"Invalid JSON format: {str(e)}")
    except ValueError as e:
        logger.error(f"Validation error: {str(e)}")
        raise
    except Exception as e:
        logger.error(f"Unexpected error parsing payload: {str(e)}")
        raise ValueError(f"Error processing request payload: {str(e)}")

#This method has been locked down to be only called from tenant registration service
def create_tenant(event, context):
    try:
        # Security: Added safe JSON parsing with schema validation
        tenant_details = parse_and_validate_json(event, validate_tenant_schema)          
        response = table_tenant_details.put_item(
            Item={
                    'tenantId': tenant_details['tenantId'],
                    'tenantName' : tenant_details['tenantName'],
                    'tenantAddress': tenant_details['tenantAddress'],
                    'tenantEmail': tenant_details['tenantEmail'],
                    'tenantPhone': tenant_details['tenantPhone'],
                    'tenantTier': tenant_details['tenantTier'],                    
                    'isActive': True                    
                }
            )                    

    except ValueError as e:
        logger.error(f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        raise Exception('Error creating a new tenant', e)
    else:
        return utils.create_success_response("Tenant Created")

def get_tenants(event, context):
    
    try:
        response = table_tenant_details.scan()
    except Exception as e:
        raise Exception('Error getting all tenants', e)
    else:
        return utils.generate_response(response['Items'])    

@tracer.capture_lambda_handler
def update_tenant(event, context):
    
    requesting_tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']

    try:
        # Security: Added safe JSON parsing with schema validation
        tenant_details = parse_and_validate_json(event, validate_tenant_update_schema)
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.log_with_tenant_context(event, f"Error parsing request: {str(e)}")
        return utils.create_error_response("Invalid request", 400)
    
    tenant_id = event['pathParameters']['tenantid']
    
    tracer.put_annotation(key="TenantId", value=tenant_id)
    
    logger.log_with_tenant_context(event, "Request received to update tenant")
    
    if ((auth_manager.isTenantAdmin(user_role) and tenant_id == requesting_tenant_id) or auth_manager.isSystemAdmin(user_role)):
        
        response_update = table_tenant_details.update_item(
            Key={
                'tenantId': tenant_id,
            },
            UpdateExpression="set tenantName = :tenantName, tenantAddress = :tenantAddress, tenantEmail = :tenantEmail, tenantPhone = :tenantPhone, tenantTier=:tenantTier",
            ExpressionAttributeValues={
                    ':tenantName' : tenant_details['tenantName'],
                    ':tenantAddress': tenant_details['tenantAddress'],
                    ':tenantEmail': tenant_details['tenantEmail'],
                    ':tenantPhone': tenant_details['tenantPhone'],
                    ':tenantTier': tenant_details['tenantTier']
                },
            ReturnValues="UPDATED_NEW"
            )             
            
        
        logger.log_with_tenant_context(event, response_update)     

        logger.log_with_tenant_context(event, "Request completed to update tenant")
        return utils.create_success_response("Tenant Updated")
    else:
        logger.log_with_tenant_context(event, "Request completed as unauthorized. Only tenant admin or system admin can update tenant!")        
        return utils.create_unauthorized_response()

@tracer.capture_lambda_handler
def get_tenant(event, context):
    requesting_tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']
    tenant_id = event['pathParameters']['tenantid']    
    
    tracer.put_annotation(key="TenantId", value=tenant_id)
    
    logger.log_with_tenant_context(event, "Request received to get tenant details")
    
    if ((auth_manager.isTenantAdmin(user_role) and tenant_id == requesting_tenant_id) or auth_manager.isSystemAdmin(user_role)):
        tenant_details = table_tenant_details.get_item(
            Key={
                'tenantId': tenant_id,
            },
            AttributesToGet=[
                'tenantName',
                'tenantAddress',
                'tenantEmail',
                'tenantPhone'
            ]    
        )             
        item = tenant_details['Item']
        tenant_info = TenantInfo(item['tenantName'], item['tenantAddress'],item['tenantEmail'], item['tenantPhone'])
        logger.log_with_tenant_context(event, tenant_info)
        
        logger.log_with_tenant_context(event, "Request completed to get tenant details")
        return utils.create_success_response(tenant_info.__dict__)
    else:
        logger.log_with_tenant_context(event, "Request completed as unauthorized. Only tenant admin or system admin can deactivate tenant!")        
        return utils.create_unauthorized_response()  

@tracer.capture_lambda_handler
def deactivate_tenant(event, context):
    
    url_disable_users = os.environ['DISABLE_USERS_BY_TENANT']
    stage_name = event['requestContext']['stage']
    host = event['headers']['Host']
    auth = utils.get_auth(host, region)
    headers = utils.get_headers(event)

    requesting_tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']
    tenant_id = event['pathParameters']['tenantid']
    
    tracer.put_annotation(key="TenantId", value=tenant_id)    
    logger.log_with_tenant_context(event, "Request received to deactivate tenant")

    if ((auth_manager.isTenantAdmin(user_role) and tenant_id == requesting_tenant_id) or auth_manager.isSystemAdmin(user_role)):
        response = table_tenant_details.update_item(
            Key={
                'tenantId': tenant_id,
            },
            UpdateExpression="set isActive = :isActive",
            ExpressionAttributeValues={
                    ':isActive': False
                },
            ReturnValues="ALL_NEW"
            )             
        
        logger.log_with_tenant_context(event, response)

        update_details = {}
        update_details['tenantId'] = tenant_id
        update_details['requestingTenantId'] = requesting_tenant_id
        update_details['userRole'] = user_role
        update_user_response = __invoke_disable_users(update_details, headers, auth, host, stage_name, url_disable_users)
        logger.log_with_tenant_context(event, update_user_response)

        logger.log_with_tenant_context(event, "Request completed to deactivate tenant")
        return utils.create_success_response("Tenant Deactivated")
    else:
        logger.log_with_tenant_context(event, "Request completed as unauthorized. Only tenant admin or system admin can deactivate tenant!")        
        return utils.create_unauthorized_response()  

@tracer.capture_lambda_handler
def activate_tenant(event, context):
    url_enable_users = os.environ['ENABLE_USERS_BY_TENANT']
    stage_name = event['requestContext']['stage']
    host = event['headers']['Host']
    auth = utils.get_auth(host, region)
    headers = utils.get_headers(event)

    requesting_tenant_id = event['requestContext']['authorizer']['tenantId']    
    user_role = event['requestContext']['authorizer']['userRole']

    tenant_id = event['pathParameters']['tenantid']
    tracer.put_annotation(key="TenantId", value=tenant_id)
    
    logger.log_with_tenant_context(event, "Request received to activate tenant")

    if (auth_manager.isSystemAdmin(user_role)):
        response = table_tenant_details.update_item(
            Key={
                'tenantId': tenant_id,
            },
            UpdateExpression="set isActive = :isActive",
            ExpressionAttributeValues={
                    ':isActive': True
                },
            ReturnValues="ALL_NEW"
            )             
        
        logger.log_with_tenant_context(event, response)

        update_details = {}
        update_details['tenantId'] = tenant_id
        update_details['requestingTenantId'] = requesting_tenant_id
        update_details['userRole'] = user_role
        update_user_response = __invoke_enable_users(update_details, headers, auth, host, stage_name, url_enable_users)
        logger.log_with_tenant_context(event, update_user_response)

        logger.log_with_tenant_context(event, "Request completed to activate tenant")
        return utils.create_success_response("Tenant Activated")
    else:
        logger.log_with_tenant_context(event, "Request completed as unauthorized. Only system admin can activate tenant!")        
        return utils.create_unauthorized_response()   
    
def __invoke_disable_users(update_details, headers, auth, host, stage_name, invoke_url):
    try:
        url = ''.join(['https://', host, '/', stage_name, invoke_url, '/'])
        response = requests.put(url, data=json.dumps(update_details), auth=auth, headers=headers) 
        
        logger.info(response.status_code)
        if (int(response.status_code) != int(utils.StatusCodes.SUCCESS.value)):
            raise Exception('Error occured while disabling users for the tenant')     
        
    except Exception as e:
        logger.error('Error occured while disabling users for the tenant')
        raise Exception('Error occured while disabling users for the tenant', e) 
    else:
        return "Success invoking disable users"

def __invoke_enable_users(update_details, headers, auth, host, stage_name, invoke_url):
    try:
        url = ''.join(['https://', host, '/', stage_name, invoke_url, '/'])
        response = requests.put(url, data=json.dumps(update_details), auth=auth, headers=headers) 
        
        logger.info(response.status_code)
        if (int(response.status_code) != int(utils.StatusCodes.SUCCESS.value)):
            raise Exception('Error occured while enabling users for the tenant')     
        
    except Exception as e:
        logger.error('Error occured while enabling users for the tenant')
        raise Exception('Error occured while enabling users for the tenant', e) 
    else:
        return "Success invoking enable users"

class TenantInfo:
    def __init__(self, tenant_name, tenant_address, tenant_email, tenant_phone):
        self.tenant_name = tenant_name
        self.tenant_address = tenant_address
        self.tenant_email = tenant_email
        self.tenant_phone = tenant_phone

   