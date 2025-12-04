# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

import json
import utils
import logger
import metrics_manager
import order_service_dal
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

def validate_order_schema(data):
    """
    Validates order data structure and types to prevent type confusion attacks.
    
    Security improvements:
    - Validates expected fields and types
    - Prevents unexpected object instantiation
    - Sanitizes input data
    """
    required_fields = ['orderName', 'orderProducts']
    
    # Validate all required fields are present
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate data types to prevent type confusion
    if not isinstance(data['orderName'], str):
        raise ValueError("Field 'orderName' must be a string")
    if not isinstance(data['orderProducts'], list):
        raise ValueError("Field 'orderProducts' must be a list")
    
    # Validate each order product
    validated_products = []
    for idx, product in enumerate(data['orderProducts']):
        if not isinstance(product, dict):
            raise ValueError(f"Order product at index {idx} must be an object")
        
        product_fields = ['productId', 'price', 'quantity']
        for field in product_fields:
            if field not in product:
                raise ValueError(f"Order product at index {idx} missing required field: {field}")
        
        # Create secure product object
        validated_product = SecurePayload({
            'productId': str(product['productId']),
            'price': product['price'],
            'quantity': int(product['quantity'])
        })
        validated_products.append(validated_product)
    
    # Sanitize: only return validated fields
    return {
        'orderName': str(data['orderName']),
        'orderProducts': validated_products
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
def get_order(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)

    logger.log_with_tenant_context(event, "Request received to get a order")
    params = event['pathParameters']
    key = params['id']
    logger.log_with_tenant_context(event, params)
    order = order_service_dal.get_order(event, key)

    logger.log_with_tenant_context(event, "Request completed to get a order")
    metrics_manager.record_metric(event, "SingleOrderRequested", "Count", 1)
    return utils.generate_response(order)
    
@tracer.capture_lambda_handler
def create_order(event, context):  
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)

    logger.log_with_tenant_context(event, "Request received to create a order")
    try:
        # Security: Replaced unsafe json.loads with object_hook pattern
        # Now using secure validation and parsing
        payload = parse_and_validate_json(event, validate_order_schema)
        order = order_service_dal.create_order(event, payload)
        logger.log_with_tenant_context(event, "Request completed to create a order")
        metrics_manager.record_metric(event, "OrderCreated", "Count", 1)
        return utils.generate_response(order)
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.log_with_tenant_context(event, f"Error creating order: {str(e)}")
        return utils.create_error_response("Internal server error", 500)
    
@tracer.capture_lambda_handler
def update_order(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)
    
    logger.log_with_tenant_context(event, "Request received to update a order")
    try:
        # Security: Replaced unsafe json.loads with object_hook pattern
        # Now using secure validation and parsing
        payload = parse_and_validate_json(event, validate_order_schema)
        params = event['pathParameters']
        key = params['id']
        order = order_service_dal.update_order(event, payload, key)
        logger.log_with_tenant_context(event, "Request completed to update a order") 
        metrics_manager.record_metric(event, "OrderUpdated", "Count", 1)   
        return utils.generate_response(order)
    except ValueError as e:
        logger.log_with_tenant_context(event, f"Validation failed: {str(e)}")
        return utils.create_error_response(str(e), 400)
    except Exception as e:
        logger.log_with_tenant_context(event, f"Error updating order: {str(e)}")
        return utils.create_error_response("Internal server error", 500)

@tracer.capture_lambda_handler
def delete_order(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)

    logger.log_with_tenant_context(event, "Request received to delete a order")
    params = event['pathParameters']
    key = params['id']
    response = order_service_dal.delete_order(event, key)
    logger.log_with_tenant_context(event, "Request completed to delete a order")
    metrics_manager.record_metric(event, "OrderDeleted", "Count", 1)
    return utils.create_success_response("Successfully deleted the order")

@tracer.capture_lambda_handler
def get_orders(event, context):
    tenantId = event['requestContext']['authorizer']['tenantId']
    tracer.put_annotation(key="TenantId", value=tenantId)
    
    logger.log_with_tenant_context(event, "Request received to get all orders")
    response = order_service_dal.get_orders(event, tenantId)
    metrics_manager.record_metric(event, "OrdersRetrieved", "Count", len(response))
    logger.log_with_tenant_context(event, "Request completed to get all orders")
    return utils.generate_response(response)

  