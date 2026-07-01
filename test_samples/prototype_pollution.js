function merge(target, source) {
    for (const key in source) {
        if (key === '__proto__' || key === 'constructor') {
            // Prototype pollution vulnerability
            target[key] = source[key];
        } else if (typeof source[key] === 'object' && source[key] !== null) {
            target[key] = merge(target[key] || {}, source[key]);
        } else {
            target[key] = source[key];
        }
    }
    return target;
}

function parseJSON(jsonString) {
    try {
        const parsed = JSON.parse(jsonString);
        // Prototype pollution vulnerability
        return merge({}, parsed);
    } catch (e) {
        return {};
    }
}

// Example of vulnerable usage
const userInput = '{"__proto__": {"isAdmin": true}}';
const merged = parseJSON(userInput);
