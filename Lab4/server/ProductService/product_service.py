# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

import json
import utils
import logger
import metrics_manager
import product_service_dal
from aws_lambda_powertools import Tracer
tracer = Tracer()

# Security: Maximum payload size (1MB) to prevent DoS attacks
MAX_PAYLOAD_SIZE = 1024 * 1024

class SecurePayload:
    """
    Secure wrapper for JSON payloads that provides attribute access
    without the security risks of SimpleNamespace.
    """
    def __init__(self, data):
        self.__dict__.update(data)

def validate_product_schema(data):
    """
    Validates product data structure and types to prevent type confusion attacks.
    
    Security improvements:
    - Validates expected fields and types
    - Prevents unexpected object instantiation
    - Sanitizes input data
    """
    required_fields = ['sku', 'name', 'price', 'category']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types to prevent type confusion
    if not isinstance(data['sku'], str):
        raise ValueError("Field 'sku' must be a string")
    if not isinstance(data['name'], str):
        raise ValueError("Field 'name' must be a string")
    if not isinstance(data['price'], (int, float, str)):
        raise ValueError("Field 'price' must be a number or string")
    if not isinstance(data['category'], str):
        raise ValueError("Field 'category' must be a string")
    
    # Sanitize: only return validated fields to prevent injection of unexpected attributes
    return {
        'sku': str(data['sku']),
        'name': str(data['name']),
        'price': data['price'],
        'category': str(data['category'])
    }

def parse_and_validate_json(event, schema_validator):
    """
    Safely parses and validates JSON payload.
    
    Security improvements:
    - Validates payload size before parsing
    - Handles malformed JSON gracefully
    - Validates against schema
    - No use of object_hook which can lead to unsafe object instantiation
    """
    try:
        # Security: Check payload size to prevent DoS through large payloads
        body = event.get('body', '')
        if len(body) > MAX_PAYLOAD_SIZE:
            raise ValueError(f"Payload size exceeds maximum allowed size of {MAX_PAYLOAD_SIZE} bytes")
        
        # Security: Parse JSON without object_hook to prevent unsafe object instantiation
        data = json.loads(body)
        
        # Security: Validate schema and sanitize data
        validated_data = schema_validator(data)
        
        # Return secure payload object with attribute access
        return SecurePayload(validated_data)
        
    except json.JSONDecodeError as e:
        logger.log_with_tenant_context(event, f"Invalid JSON format: {str(e)}")
        raise ValueError(f"Invalid JSON format: {str(e)}")
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation error: {str(e)}")
        raise
    except Exception as e:
        logger.log_with_tenant_context(event, f"Unexpected error parsing payload: {str(e)}")
        raise ValueError(f"Error processing request payload: {str(e)}")

@tracer.capture_lambda_handler
def get_product(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)
    
    logger.log_with_tenant_context(event, "Request received to get a product")
    params = event['pathParameters']
    logger.log_with_tenant_context(event, params)
    key = params['id']
    logger.log_with_tenant_context(event, key)
    product = product_service_dal.get_product(event, key)

    logger.log_with_tenant_context(event, "Request completed to get a product")
    metrics_manager.record_metric(event, "SingleProductRequested", "Count", 1)
    return utils.generate_response(product)
    
@tracer.capture_lambda_handler
def create_product(event, context):    
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)

    logger.log_with_tenant_context(event, "Request received to create a product")
    try:
        # Security: Replaced unsafe json.loads with object_hook pattern
        # Now using secure validation and parsing
        payload = parse_and_validate_json(event, validate_product_schema)
        product = product_service_dal.create_product(event, payload)
        logger.log_with_tenant_context(event, "Request completed to create a product")
        metrics_manager.record_metric(event, "ProductCreated", "Count", 1)
        return utils.generate_response(product)
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.log_with_tenant_context(event, f"Error creating product: {str(e)}")
        return utils.create_error_response("Internal server error", 500)
    
@tracer.capture_lambda_handler
def update_product(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)

    logger.log_with_tenant_context(event, "Request received to update a product")
    try:
        # Security: Replaced unsafe json.loads with object_hook pattern
        # Now using secure validation and parsing
        payload = parse_and_validate_json(event, validate_product_schema)
        params = event['pathParameters']
        key = params['id']
        product = product_service_dal.update_product(event, payload, key)
        logger.log_with_tenant_context(event, "Request completed to update a product") 
        metrics_manager.record_metric(event, "ProductUpdated", "Count", 1)   
        return utils.generate_response(product)
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.log_with_tenant_context(event, f"Error updating product: {str(e)}")
        return utils.create_error_response("Internal server error", 500)

@tracer.capture_lambda_handler
def delete_product(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)

    logger.log_with_tenant_context(event, "Request received to delete a product")
    params = event['pathParameters']
    key = params['id']
    response = product_service_dal.delete_product(event, key)
    logger.log_with_tenant_context(event, "Request completed to delete a product")
    metrics_manager.record_metric(event, "ProductDeleted", "Count", 1)
    return utils.create_success_response("Successfully deleted the product")

@tracer.capture_lambda_handler
def get_products(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)
    
    logger.log_with_tenant_context(event, "Request received to get all products")
    response = product_service_dal.get_products(event, tenantId)
    metrics_manager.record_metric(event, "ProductsRetrieved", "Count", len(response))
    logger.log_with_tenant_context(event, "Request completed to get all products")
    return utils.generate_response(response)

  