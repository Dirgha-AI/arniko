package fixtures;

import com.fasterxml.jackson.databind.ObjectMapper;

public class Mapper {
    // Default typing stays off: `enableDefaultTyping()` would let the document
    // name the class, so this mapper reads a concrete type instead.
    private final ObjectMapper mapper = new ObjectMapper();

    User read(String payload) throws Exception {
        return mapper.readValue(payload, User.class);
    }
}
