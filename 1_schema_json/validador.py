import json
from jsonschema import validate, ValidationError

with open('lector_json.json','r') as archive:
    event_contract = json.load(archive)
with open('alarma_json.json','r') as archive:
    alarm_contract = json.load(archive)

def validate_event(event):
    try:
        validate(instance=event, schema=event_contract)
        return True
    except ValidationError as error:
        print(f"Event validation error: {error.message}")
        return False
def validate_alarm(alarm):
    try:
        validate(instance=alarm, schema=alarm_contract)
        return True
    except ValidationError as error:
        print(f"Alarm validation error: {error.message}")
        return False