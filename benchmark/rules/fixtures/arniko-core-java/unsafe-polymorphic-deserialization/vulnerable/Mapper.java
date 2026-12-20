package fixtures;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;

public class Mapper {
    ObjectMapper mapper = new ObjectMapper().enableDefaultTyping();

    ObjectMapper other = new ObjectMapper();

    void enable() {
        other.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL, com.fasterxml.jackson.annotation.JsonTypeInfo.As.PROPERTY);
    }
}
